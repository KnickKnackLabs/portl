//! Cancellation-safe ownership and plain byte forwarding for TCP tunnels.

use std::io;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::endpoint::SendStream;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy};
use tokio::net::TcpStream;

use crate::io::BufferedRecv;

#[cfg(test)]
mod model;

/// A bare QUIC send stream implicitly sends FIN on drop. Reset it instead
/// unless we successfully finish it or transfer ownership to another bridge.
pub struct PendingSend {
    stream: Option<SendStream>,
}

impl PendingSend {
    #[must_use]
    pub fn new(stream: SendStream) -> Self {
        Self {
            stream: Some(stream),
        }
    }

    pub fn get_mut(&mut self) -> &mut SendStream {
        self.stream.as_mut().expect("pending QUIC send")
    }

    /// Disarm the reset for an immediate handoff or intentional clean close.
    pub fn into_inner(mut self) -> SendStream {
        self.stream.take().expect("pending QUIC send")
    }

    pub fn finish(mut self) -> Result<()> {
        self.get_mut().finish()?;
        drop(self.into_inner());
        Ok(())
    }
}

impl Drop for PendingSend {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.stream {
            let _ = stream.reset(1_u32.into());
        }
    }
}

/// Reset on failure or cancellation until the copy to TCP and its write
/// shutdown succeed. Then close normally so queued bytes and FIN can drain,
/// even if the opposite direction fails or is cancelled.
pub struct PendingTcp {
    stream: Option<TcpStream>,
    delivered: bool,
}

impl PendingTcp {
    #[must_use]
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream: Some(stream),
            delivered: false,
        }
    }

    pub fn get_mut(&mut self) -> &mut TcpStream {
        self.bridge_parts().0
    }

    // Keep completion on the guard: cancellation skips code after the join.
    pub(crate) fn bridge_parts(&mut self) -> (&mut TcpStream, &mut bool) {
        let stream = self.stream.as_mut().expect("pending TCP socket");
        (stream, &mut self.delivered)
    }

    /// Disarm abortive close for an immediate handoff or intentional clean close.
    pub fn into_inner(mut self) -> TcpStream {
        self.stream.take().expect("pending TCP socket")
    }
}

impl Drop for PendingTcp {
    fn drop(&mut self) {
        if !self.delivered
            && let Some(stream) = &self.stream
            && SockRef::from(stream)
                .set_linger(Some(Duration::ZERO))
                .is_err()
        {
            tracing::warn!("Could not arm TCP reset");
        }
    }
}

// macOS can report ENOTCONN when shutdown races the peer closing. Never
// apply this exception to a read, a write, or the QUIC stream's finish.
pub(crate) fn tcp_shutdown(result: io::Result<()>, delivered: &mut bool) -> io::Result<()> {
    if let Err(error) = result
        && error.kind() != io::ErrorKind::NotConnected
    {
        return Err(error);
    }
    *delivered = true;
    Ok(())
}

/// Forward plain bytes, returning counts in TCP-to-QUIC, QUIC-to-TCP order.
/// Arm both guards before returning, even if the future is never polled.
pub fn forward_tcp(
    tcp: TcpStream,
    send: SendStream,
    recv: BufferedRecv,
) -> impl Future<Output = Result<(u64, u64)>> + Send {
    let mut tcp = PendingTcp::new(tcp);
    let mut send = PendingSend::new(send);
    async move {
        let (stream, delivered) = tcp.bridge_parts();
        let (read, write) = stream.split();
        pump(read, write, recv, &mut send.stream, delivered).await
    }
}

async fn pump(
    mut tcp_read: impl AsyncRead + Unpin,
    mut tcp_write: impl AsyncWrite + Unpin,
    mut recv: impl AsyncRead + Unpin,
    send: &mut Option<impl AsyncWrite + Unpin>,
    delivered: &mut bool,
) -> Result<(u64, u64)> {
    let to_quic = async {
        let stream = send.as_mut().expect("pending QUIC send");
        let bytes = copy(&mut tcp_read, stream)
            .await
            .context("copy local to remote")?;
        stream.shutdown().await.context("finish remote write")?;
        // QUIC shutdown sent FIN. A later failure in the other direction must
        // not reset this stream, even if the peer has yet to read the tail.
        *send = None;
        Ok::<_, anyhow::Error>(bytes)
    };
    let to_tcp = async {
        let bytes = copy(&mut recv, &mut tcp_write)
            .await
            .context("copy remote to local")?;
        tcp_shutdown(tcp_write.shutdown().await, delivered).context("finish local write")?;
        Ok::<_, anyhow::Error>(bytes)
    };
    tokio::try_join!(to_quic, to_tcp)
}
