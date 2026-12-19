//! Opt-in TCP forwarding with framed uploads and an unframed response stream.

use std::io::{self, IoSlice};

use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::endpoint::SendStream;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::io::BufferedRecv;

#[cfg(feature = "test-util")]
pub mod codec;
#[cfg(not(feature = "test-util"))]
mod codec;
mod history;
mod record;
#[cfg(test)]
mod replay;
mod response;
mod upload;

use history::Exchange;
pub use history::History;

pub const ALPN: &[u8] = b"portl/tcp-delta/v1";
pub const MAX_BODY: usize = 2 * 1024 * 1024;
pub const MAX_HEAD: usize = 32 * 1024;
pub const MAX_REPLY: usize = 256 * 1024;

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub upstream_bytes: u64,
    pub downstream_bytes: u64,
    /// Upload records, including framing but excluding the handshake and QUIC.
    pub framed_bytes: u64,
    pub independent: u64,
    pub deltas: u64,
    /// Logical upload bytes carried in raw records.
    pub raw_bytes: u64,
}

// A bare SendStream implicitly sends FIN on drop. Arm this guard before returning
// either future so even cancellation before the first poll sends a reset instead.
struct PendingSend {
    stream: SendStream,
    finished: bool,
}

impl PendingSend {
    fn new(stream: SendStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    fn finish(mut self) -> Result<()> {
        self.stream.finish().context("finish delta stream")?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for PendingSend {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.stream.reset(1_u32.into());
        }
    }
}

/// Forward a local socket after the peer has acknowledged the TCP destination.
pub fn client(
    mut tcp: TcpStream,
    send: SendStream,
    recv: BufferedRecv,
    history: History,
    host: &str,
    port: u16,
) -> impl Future<Output = Result<Stats>> + Send + use<> {
    let mut send = PendingSend::new(send);
    let exchange = Exchange::new(history, host, port);
    async move {
        let (input, output) = tcp.split();
        let upload = async {
            let stats = record::encode(input, &mut send.stream, &exchange).await?;
            send.finish()?;
            Ok::<_, anyhow::Error>(stats)
        };
        let download = copy_response(recv, output, |bytes| exchange.observe(bytes));
        let (mut stats, bytes) = tokio::try_join!(upload, download)?;
        stats.downstream_bytes = bytes;
        Ok(stats)
    }
}

/// Bridge an accepted stream to its authorized, connected TCP destination.
pub fn agent(
    mut tcp: TcpStream,
    send: SendStream,
    recv: BufferedRecv,
    history: History,
    host: &str,
    port: u16,
) -> impl Future<Output = Result<()>> + Send + use<> {
    let mut send = PendingSend::new(send);
    let exchange = Exchange::new(history, host, port);
    async move {
        let (mut input, mut output) = tcp.split();
        let upload = async {
            record::decode(recv, &mut output, &exchange).await?;
            output.shutdown().await.context("shutdown TCP upload")
        };
        let download = async {
            let mut buffer = vec![0; 8192];
            loop {
                let n = input.read(&mut buffer).await.context("read TCP response")?;
                if n == 0 {
                    return send.finish();
                }
                let bytes = &buffer[..n];
                exchange.observe(bytes);
                send.stream
                    .write_all(bytes)
                    .await
                    .context("write QUIC response")?;
            }
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}

async fn copy_response(
    recv: BufferedRecv,
    mut tcp: impl AsyncWrite + Unpin,
    observe: impl Fn(&[u8]),
) -> Result<u64> {
    const BATCH: usize = 16;

    // A response can arrive in the same read as TcpAck, with no more data due
    // until the caller has processed it. Never wait for another chunk first.
    let (mut recv, prefix) = recv.into_parts();
    let mut copied = prefix.len() as u64;
    if !prefix.is_empty() {
        observe(&prefix);
        tcp.write_all(&prefix).await.context("write TCP prefix")?;
    }
    drop(prefix);

    let mut chunks = [const { Bytes::new() }; BATCH];
    while let Some(count) = recv
        .read_many_chunks(&mut chunks)
        .await
        .context("read QUIC response")?
    {
        let batch = &mut chunks[..count];
        let mut slices = [IoSlice::new(&[]); BATCH];
        // Feed each byte once, not once per partial write attempt.
        for (slice, chunk) in slices.iter_mut().zip(batch.iter()) {
            observe(chunk);
            *slice = IoSlice::new(chunk);
        }
        copied += write_batch(&mut tcp, &mut slices[..count])
            .await
            .context("write TCP response")?;
        batch.fill_with(Bytes::new);
    }
    tcp.shutdown().await.context("shutdown TCP response")?;
    Ok(copied)
}

async fn write_batch(
    mut tcp: impl AsyncWrite + Unpin,
    mut slices: &mut [IoSlice<'_>],
) -> io::Result<u64> {
    let mut copied = 0;
    while !slices.is_empty() {
        let n = tcp.write_vectored(slices).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut slices, n);
        copied += n as u64;
    }
    Ok(copied)
}

/// Measure the ordered response copy path without a history observer.
#[cfg(any(test, feature = "test-util"))]
pub async fn chunk_copy(recv: BufferedRecv, tcp: impl AsyncWrite + Unpin) -> Result<u64> {
    copy_response(recv, tcp, |_| {}).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn partial_vectored_writes_preserve_chunk_tails() -> io::Result<()> {
        let (writer, mut reader) = tokio::io::duplex(3);
        let mut batch = [
            IoSlice::new(b"ab"),
            IoSlice::new(b"cdef"),
            IoSlice::new(b"ghi"),
        ];
        let mut received = [0; 9];
        let (copied, _) = tokio::try_join!(
            write_batch(writer, &mut batch),
            reader.read_exact(&mut received),
        )?;
        assert_eq!(received, *b"abcdefghi");
        assert_eq!(copied, 9);
        Ok(())
    }

    #[tokio::test]
    async fn stalled_write_does_not_report_a_short_copy_as_success() {
        let mut output = [0; 3];
        let mut batch = [IoSlice::new(b"ab"), IoSlice::new(b"cde")];
        let writer = io::Cursor::new(&mut output[..]);
        let error = write_batch(writer, &mut batch).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(output, *b"abc");
    }
}
