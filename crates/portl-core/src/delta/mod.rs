//! Opt-in TCP forwarding with framed uploads and version-specific downloads.

use std::io::{self, IoSlice};

use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::endpoint::SendStream;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::io::BufferedRecv;
use crate::net::tcp_bridge::{PendingSend, PendingTcp, tcp_shutdown};

#[cfg(feature = "test-util")]
pub mod codec;
#[cfg(not(feature = "test-util"))]
mod codec;
mod download;
#[cfg(test)]
mod framing_model;
mod history;
mod record;
#[cfg(test)]
mod replay;
mod response;
#[cfg(test)]
mod stream_replay;
mod upload;

pub use download::ReplyReadError;
use history::Exchange;
pub use history::History;

pub const ALPN_V2: &[u8] = b"portl/tcp-delta/v2";
pub const ALPN_V3: &[u8] = b"portl/tcp-delta/v3";
pub const MAX_BODY: usize = 2 * 1024 * 1024;
pub const MAX_HEAD: usize = 32 * 1024;
pub const MAX_REPLY: usize = 256 * 1024;

#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum Version {
    V2,
    V3,
}

impl Version {
    #[must_use]
    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::V2 => ALPN_V2,
            Self::V3 => ALPN_V3,
        }
    }

    #[must_use]
    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        match alpn {
            ALPN_V2 => Some(Self::V2),
            ALPN_V3 => Some(Self::V3),
            _ => None,
        }
    }

    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }
}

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
    /// Download bytes on QUIC, including the v3 end record, or unchanged bytes in v2.
    pub download_framed_bytes: u64,
    /// Logical download bytes carried in compressed records.
    pub download_compressed_bytes: u64,
    /// Download records, excluding the v3 end record.
    pub download_records: u64,
    /// Masked upload records sent without reuse.
    pub masked_seeds: u64,
    /// Logical upload bytes reused by masked records.
    pub masked_reused_bytes: u64,
}

fn bridge_tcp<T>(
    stream: TcpStream,
    run: impl AsyncFnOnce(&mut TcpStream, &mut bool) -> Result<T>,
) -> impl Future<Output = Result<T>> {
    // Like PendingSend, own the guard even if the future is never polled.
    let mut tcp = PendingTcp::new(stream);
    async move {
        let (stream, delivered) = tcp.bridge_parts();
        stream.set_nodelay(true).context("set TCP_NODELAY")?;
        run(stream, delivered).await
    }
}

/// Forward a local socket after the peer has acknowledged the TCP destination.
pub fn client(
    tcp: TcpStream,
    send: SendStream,
    recv: BufferedRecv,
    history: History,
    host: &str,
    port: u16,
    version: Version,
) -> impl Future<Output = Result<Stats>> + Send + use<> {
    let mut send = PendingSend::new(send);
    let exchange = Exchange::new(history, host, port, version);
    bridge_tcp(tcp, async move |tcp, delivered| {
        let (input, mut output) = tcp.split();
        let upload = async {
            let stats = record::encode(input, send.get_mut(), &exchange).await?;
            send.finish().context("finish delta stream")?;
            Ok::<_, anyhow::Error>(stats)
        };
        let download = async {
            match version {
                Version::V2 => {
                    let bytes = copy_response(recv, output, delivered, |bytes| {
                        exchange.observe(bytes);
                    })
                    .await?;
                    Ok(download::Report {
                        logical: bytes,
                        framed: bytes,
                        compressed: 0,
                        records: 0,
                    })
                }
                Version::V3 => {
                    // Read the BufferedRecv itself so a coalesced ACK prefix is
                    // decoded before polling QUIC again.
                    let report = download::decode(recv, &mut output, &exchange).await?;
                    tcp_shutdown(output.shutdown().await, delivered)
                        .context("shutdown TCP response")?;
                    Ok::<_, anyhow::Error>(report)
                }
            }
        };
        let (mut stats, reply) = tokio::try_join!(upload, download)?;
        stats.downstream_bytes = reply.logical;
        stats.download_framed_bytes = reply.framed;
        stats.download_compressed_bytes = reply.compressed;
        stats.download_records = reply.records;
        Ok(stats)
    })
}

/// Bridge an accepted stream to its authorized, connected TCP destination.
pub fn agent(
    tcp: TcpStream,
    send: SendStream,
    recv: BufferedRecv,
    history: History,
    host: &str,
    port: u16,
    version: Version,
) -> impl Future<Output = Result<()>> + Send + use<> {
    let mut send = PendingSend::new(send);
    let exchange = Exchange::new(history, host, port, version);
    bridge_tcp(tcp, async move |tcp, delivered| {
        let (mut input, mut output) = tcp.split();
        let upload = async {
            record::decode(recv, &mut output, &exchange).await?;
            tcp_shutdown(output.shutdown().await, delivered).context("shutdown TCP upload")
        };
        let download = async {
            match version {
                Version::V2 => {
                    let mut buffer = vec![0; 8192];
                    loop {
                        let n = input.read(&mut buffer).await.context("read TCP response")?;
                        if n == 0 {
                            break;
                        }
                        let bytes = &buffer[..n];
                        exchange.observe(bytes);
                        send.get_mut()
                            .write_all(bytes)
                            .await
                            .context("write QUIC response")?;
                    }
                }
                Version::V3 => download::encode(input, send.get_mut(), &exchange).await?,
            }
            send.finish().context("finish delta stream")
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    })
}

async fn copy_response(
    recv: BufferedRecv,
    mut tcp: impl AsyncWrite + Unpin,
    delivered: &mut bool,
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
    tcp_shutdown(tcp.shutdown().await, delivered).context("shutdown TCP response")?;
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
    copy_response(recv, tcp, &mut false, |_| {}).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::endpoint::{Connection, ReadError, RecvStream};
    use tokio::net::TcpListener;

    use crate::endpoint::Endpoint;
    use crate::net::tcp_bridge::forward_tcp;
    use crate::wire::tcp::ALPN_TCP_V1;

    use super::*;

    async fn tcp_pair() -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let (stream, (peer, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        Ok((stream, peer))
    }

    type ConnectedStream = (Connection, SendStream, RecvStream);

    async fn quic_streams(
        dialer: &Endpoint,
        listener: &Endpoint,
        alpn: &[u8],
    ) -> Result<(ConnectedStream, ConnectedStream)> {
        listener.inner().set_alpns(vec![alpn.to_vec()]);
        let open = async {
            let conn = dialer.inner().connect(listener.addr(), alpn).await?;
            let (mut send, recv) = conn.open_bi().await?;
            // The first write makes the stream visible to the acceptor.
            send.write_all(&[0]).await?;
            Ok::<_, anyhow::Error>((conn, send, recv))
        };
        let accept = async {
            let conn = listener
                .inner()
                .accept()
                .await
                .context("accept QUIC")?
                .await?;
            let (send, mut recv) = conn.accept_bi().await?;
            recv.read_exact(&mut [0]).await?;
            Ok((conn, send, recv))
        };
        tokio::try_join!(open, accept)
    }

    async fn expect_reset(mut peer: TcpStream) -> Result<()> {
        let error = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut [0]))
            .await?
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        Ok(())
    }

    async fn expect_quic_reset(mut peer: RecvStream) -> Result<()> {
        let read = peer.read(&mut [0]).await;
        assert!(
            matches!(&read, Err(ReadError::Reset(code)) if *code == 1_u32.into()),
            "expected QUIC reset instead of FIN, got {read:?}",
        );
        Ok(())
    }

    #[tokio::test]
    async fn banner_and_reverse_traffic_survive_tcp_half_close() -> Result<()> {
        let (stream, mut peer) = tcp_pair().await?;
        peer.write_all(b"banner").await?;
        let bridge = bridge_tcp(stream, async |tcp, delivered| {
            assert!(tcp.nodelay()?);
            let (mut input, mut output) = tcp.split();
            let mut banner = [0; 6];
            input.read_exact(&mut banner).await?;
            assert_eq!(&banner, b"banner");
            output.write_all(b"request").await?;
            tcp_shutdown(output.shutdown().await, delivered)?;

            let mut request = Vec::new();
            peer.read_to_end(&mut request).await?;
            assert_eq!(request, b"request");
            peer.write_all(b"tail").await?;
            peer.shutdown().await?;
            let mut tail = Vec::new();
            input.read_to_end(&mut tail).await?;
            assert_eq!(tail, b"tail");
            Ok(())
        });
        tokio::time::timeout(Duration::from_secs(5), bridge).await?
    }

    #[tokio::test]
    async fn failed_bridge_resets_after_partial_response_even_with_request_fin() -> Result<()> {
        let (stream, mut peer) = tcp_pair().await?;
        peer.shutdown().await?;
        let error = bridge_tcp(stream, async |tcp, _| {
            tcp.write_all(b"partial").await?;
            peer.read_exact(&mut [0; 7]).await?;
            tcp.read_exact(&mut [0]).await?;
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
        expect_reset(peer).await
    }

    #[tokio::test]
    async fn cancelling_during_io_resets_tcp() -> Result<()> {
        let (stream, mut peer) = tcp_pair().await?;
        let task = tokio::spawn(bridge_tcp(stream, async |tcp, _| {
            tcp.write_all(b"x").await?;
            tcp.read_exact(&mut [0]).await?;
            Ok(())
        }));
        peer.read_exact(&mut [0]).await?;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        expect_reset(peer).await
    }

    #[tokio::test]
    async fn cancelling_preserves_only_completed_tcp_delivery() -> Result<()> {
        for complete in [false, true] {
            let (stream, mut peer) = tcp_pair().await?;
            let (sent, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(bridge_tcp(stream, async move |tcp, delivered| {
                if complete {
                    tcp.write_all(b"response").await?;
                    tcp_shutdown(tcp.shutdown().await, delivered)?;
                }
                sent.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            }));
            ready.await?;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            if complete {
                let mut response = Vec::new();
                peer.read_to_end(&mut response).await?;
                assert_eq!(response, b"response");
            } else {
                expect_reset(peer).await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_bridges_before_first_poll_resets_tcp_and_quic() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (dialer, listener) = crate::test_util::pair().await?;
            for version in [None, Some(Version::V2), Some(Version::V3)] {
                let alpn = version.map_or(ALPN_TCP_V1, Version::alpn);
                for client_side in [true, false] {
                    let (local, remote) = quic_streams(&dialer, &listener, alpn).await?;
                    let ((_conn, send, recv), (_peer_conn, _peer_send, peer_recv)) = if client_side
                    {
                        (local, remote)
                    } else {
                        (remote, local)
                    };
                    let (tcp, peer_tcp) = tcp_pair().await?;
                    let recv = BufferedRecv::new(recv, Vec::new());
                    match version {
                        None => drop(forward_tcp(tcp, send, recv)),
                        Some(version) if client_side => drop(client(
                            tcp,
                            send,
                            recv,
                            History::default(),
                            "example.invalid",
                            80,
                            version,
                        )),
                        Some(version) => drop(agent(
                            tcp,
                            send,
                            recv,
                            History::default(),
                            "example.invalid",
                            80,
                            version,
                        )),
                    }
                    tokio::try_join!(expect_reset(peer_tcp), expect_quic_reset(peer_recv))?;
                }
            }
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn buffered_banner_is_immediate_and_reply_fin_keeps_upload_open() -> Result<()> {
        let (dialer, listener) = crate::test_util::pair().await?;
        for version in [Version::V2, Version::V3] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let ((_client_conn, send, recv), (_server_conn, mut remote_send, remote_recv)) =
                    quic_streams(&dialer, &listener, version.alpn()).await?;
                let (tcp, mut peer) = tcp_pair().await?;
                let (prefix, suffix): (&[u8], &[u8]) = match version {
                    Version::V2 => (b"ban", b"ner"),
                    Version::V3 => (b"\0\x06ban", b"ner\0\0"),
                };
                let recv = BufferedRecv::new(recv, prefix.to_vec());
                let bridge = client(
                    tcp,
                    send,
                    recv,
                    History::default(),
                    "example.invalid",
                    80,
                    version,
                );
                let drive = async {
                    let mut first = [0; 3];
                    peer.read_exact(&mut first).await?;
                    assert_eq!(&first, b"ban");

                    remote_send.write_all(suffix).await?;
                    remote_send.finish()?;
                    let mut rest = Vec::new();
                    peer.read_to_end(&mut rest).await?;
                    assert_eq!(rest, b"ner");

                    peer.write_all(b"tail").await?;
                    peer.shutdown().await?;
                    let exchange =
                        Exchange::new(History::default(), "example.invalid", 80, version);
                    let mut upload = Vec::new();
                    record::decode(remote_recv, &mut upload, &exchange).await?;
                    assert_eq!(upload, b"tail");
                    Ok::<_, anyhow::Error>(())
                };
                let (stats, ()) = tokio::try_join!(bridge, drive)?;
                assert_eq!(stats.upstream_bytes, 4);
                assert_eq!(stats.downstream_bytes, 6);
                assert_eq!(stats.download_compressed_bytes, 0);
                let (framed, records) = match version {
                    Version::V2 => (6, 0),
                    Version::V3 => (10, 1),
                };
                assert_eq!(stats.download_framed_bytes, framed);
                assert_eq!(stats.download_records, records);
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn missing_download_end_resets_tcp_and_quic_upload() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (dialer, listener) = crate::test_util::pair().await?;
            let ((_client_conn, send, recv), (_server_conn, mut remote_send, remote_recv)) =
                quic_streams(&dialer, &listener, ALPN_V3).await?;
            let (tcp, mut peer) = tcp_pair().await?;
            let bridge = client(
                tcp,
                send,
                BufferedRecv::new(recv, Vec::new()),
                History::default(),
                "example.invalid",
                80,
                Version::V3,
            );
            let drive = async {
                remote_send.write_all(b"\0\x01x").await?;
                let mut received = [0];
                peer.read_exact(&mut received).await?;
                assert_eq!(received, *b"x");

                remote_send.finish()?;
                expect_reset(peer).await?;
                expect_quic_reset(remote_recv).await
            };
            let (result, checked) = tokio::join!(bridge, drive);
            assert!(result.is_err());
            checked
        })
        .await?
    }

    #[test]
    fn shutdown_accepts_only_already_disconnected_errors() {
        use io::ErrorKind;
        let mut delivered = false;
        tcp_shutdown(Err(ErrorKind::NotConnected.into()), &mut delivered).unwrap();
        assert!(delivered);
        for kind in [ErrorKind::ConnectionReset, ErrorKind::BrokenPipe] {
            let mut delivered = false;
            let error = tcp_shutdown(Err(kind.into()), &mut delivered).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert!(!delivered);
        }
    }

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
