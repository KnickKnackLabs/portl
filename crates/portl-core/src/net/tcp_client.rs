use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpListener;

use crate::delta::Version;
use crate::io::{BufferedRecv, read_postcard_prefix};
use crate::wire::StreamPreamble;
use crate::wire::tcp::{
    ALPN_TCP_V1, ALPN_TCP_V2, TcpAck, TcpListenAck, TcpOp, TcpReq, TcpReqV2, TcpReqV2Tail,
};

use super::tcp_bridge::{PendingSend, PendingTcp, forward_tcp};
use super::{PeerSession, stream_priority};

const MAX_TCP_ACK_BYTES: usize = 64 * 1024;
const MAX_TCP_REQ_BYTES: usize = 64 * 1024;
const MAX_TCP_PREAMBLE_BYTES: usize = 8 * 1024;

/// The agent's mode byte on a successful TCP delta acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeltaMode {
    Plain = 0,
    Compressed = 1,
}

/// A negative TCP connect acknowledgement, distinct from a transport or framing error.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct TcpRequestRejected(String);

fn check_connect_ack(ack: &TcpAck, alpn: &[u8]) -> Result<()> {
    if ack.ok {
        return Ok(());
    }
    if Version::from_alpn(alpn).is_some() {
        bail!(TcpRequestRejected("tcp delta request rejected".to_owned()));
    }
    let protocol = if alpn == ALPN_TCP_V2 { "tcp v2" } else { "tcp" };
    let reason = ack.error.as_deref().unwrap_or("unknown error");
    bail!(TcpRequestRejected(format!(
        "{protocol} request rejected: {reason}"
    )))
}

pub async fn open_tcp(
    connection: &Connection,
    session: &PeerSession,
    host: &str,
    port: u16,
) -> Result<(SendStream, BufferedRecv)> {
    let alpn = if session.supports_alpn(ALPN_TCP_V2) {
        ALPN_TCP_V2
    } else {
        ALPN_TCP_V1
    };
    let (send, recv) = request_connect(connection, session, host, port, alpn).await?;
    Ok((send.into_inner(), recv))
}

/// Select the newest TCP delta version advertised by this authenticated session.
#[must_use]
pub fn delta_version(session: &PeerSession) -> Option<Version> {
    [Version::V3, Version::V2]
        .into_iter()
        .find(|version| session.supports_alpn(version.alpn()))
}

/// Open only after capability discovery. Both modes use this stream; never retry the dial.
pub async fn open_delta_tcp(
    connection: &Connection,
    session: &PeerSession,
    host: &str,
    port: u16,
    version: Version,
) -> Result<(SendStream, BufferedRecv, DeltaMode)> {
    let alpn = version.alpn();
    if !session.supports_alpn(alpn) {
        bail!("peer did not advertise TCP delta support");
    }
    let (send, recv) = request_connect(connection, session, host, port, alpn)
        .await
        .map_err(|err| {
            if err.is::<TcpRequestRejected>() {
                err
            } else {
                // QUIC errors can carry a peer-controlled close reason.
                anyhow::anyhow!("open TCP delta stream failed")
            }
        })?;
    finish_delta_open(send, recv).await
}

async fn finish_delta_open(
    send: PendingSend,
    mut recv: BufferedRecv,
) -> Result<(SendStream, BufferedRecv, DeltaMode)> {
    let mode = read_delta_mode(&mut recv).await?;
    Ok((send.into_inner(), recv, mode))
}

async fn read_delta_mode(recv: &mut (impl AsyncRead + Unpin)) -> Result<DeltaMode> {
    match recv
        .read_u8()
        .await
        .map_err(|_| anyhow::anyhow!("read TCP delta mode"))?
    {
        0 => Ok(DeltaMode::Plain),
        1 => Ok(DeltaMode::Compressed),
        _ => bail!("invalid TCP delta mode"),
    }
}

async fn request_connect(
    connection: &Connection,
    session: &PeerSession,
    host: &str,
    port: u16,
    alpn: &[u8],
) -> Result<(PendingSend, BufferedRecv)> {
    let v2 = alpn == ALPN_TCP_V2;
    let protocol = if v2 { "tcp v2" } else { "tcp" };
    let (send, recv) = connection
        .open_bi()
        .await
        .with_context(|| format!("open {protocol} stream"))?;
    let mut send = PendingSend::new(send);
    stream_priority::apply(send.get_mut(), stream_priority::forward());
    // Both delta versions use the original TCP connect request, not TcpReqV2.
    let request = if v2 {
        postcard::to_stdvec(&tcp_v2_req(
            session,
            TcpOp::Connect {
                host: host.to_owned(),
                port,
            },
        ))
    } else {
        postcard::to_stdvec(&TcpReq {
            preamble: StreamPreamble {
                peer_token: session.peer_token,
                alpn: String::from_utf8_lossy(alpn).into_owned(),
            },
            host: host.to_owned(),
            port,
        })
    };
    send.get_mut()
        .write_all(&request.with_context(|| format!("encode {protocol} request"))?)
        .await
        .with_context(|| format!("write {protocol} request"))?;
    let mut recv = BufferedRecv::new(recv, Vec::new());
    let ack: TcpAck = recv
        .read_frame(MAX_TCP_ACK_BYTES)
        .await?
        .with_context(|| format!("missing {protocol} ack"))?;
    if let Err(rejection) = check_connect_ack(&ack, alpn) {
        // The peer declined the request. Preserve that result even if it already closed.
        let _ = send.finish();
        return Err(rejection);
    }
    Ok((send, recv))
}

#[derive(Debug)]
pub struct TcpListenControl {
    pub bind_host: String,
    pub bound_port: u16,
    send: SendStream,
}

impl TcpListenControl {
    pub fn close(mut self) -> Result<()> {
        self.send.finish().context("finish tcp listen control")
    }
}

pub async fn open_tcp_listen(
    connection: &Connection,
    session: &PeerSession,
    bind_host: &str,
    bind_port: u16,
) -> Result<TcpListenControl> {
    let req = tcp_v2_req(
        session,
        TcpOp::Listen {
            bind_host: bind_host.to_owned(),
            bind_port,
        },
    );
    let (mut send, recv) = connection
        .open_bi()
        .await
        .context("open tcp listen stream")?;
    stream_priority::apply(&send, stream_priority::forward());
    send.write_all(&postcard::to_stdvec(&req).context("encode tcp listen request")?)
        .await
        .context("write tcp listen request")?;
    let mut recv = BufferedRecv::new(recv, Vec::new());
    let ack: TcpListenAck = recv
        .read_frame(MAX_TCP_ACK_BYTES)
        .await?
        .context("missing tcp listen ack")?;
    if !ack.ok {
        bail!(
            "tcp listen request rejected: {}",
            ack.error.unwrap_or_else(|| "unknown error".to_owned())
        );
    }
    let bound_port = ack
        .bound_port
        .context("tcp listen ack missing bound port")?;
    Ok(TcpListenControl {
        bind_host: bind_host.to_owned(),
        bound_port,
        send,
    })
}

#[derive(Debug)]
pub struct AcceptedTcpReverse {
    pub bind_host: String,
    pub bind_port: u16,
    pub originator_host: String,
    pub originator_port: u16,
    pub send: SendStream,
    pub recv: BufferedRecv,
}

pub async fn accept_tcp_reverse_once(
    connection: &Connection,
    session: &PeerSession,
    bind_host: &str,
    bind_port: u16,
) -> Result<AcceptedTcpReverse> {
    let (send, recv) = connection
        .accept_bi()
        .await
        .context("accept reverse tcp stream")?;
    let mut send = PendingSend::new(send);
    let (preamble, mut recv) = read_postcard_prefix::<StreamPreamble>(recv, MAX_TCP_PREAMBLE_BYTES)
        .await
        .context("read reverse tcp preamble")?;
    let tail = recv
        .read_frame::<TcpReqV2Tail>(MAX_TCP_REQ_BYTES)
        .await?
        .context("missing reverse tcp request")?;
    let req = TcpReqV2::new(preamble, tail);
    if req.preamble.peer_token != session.peer_token
        || req.preamble.alpn != String::from_utf8_lossy(ALPN_TCP_V2)
    {
        write_tcp_ack(
            send.get_mut(),
            false,
            Some("invalid tcp v2 preamble".to_owned()),
        )
        .await?;
        send.finish().context("finish invalid reverse tcp ack")?;
        bail!("invalid reverse tcp preamble")
    }

    let TcpOp::Accepted {
        bind_host: accepted_host,
        bind_port: accepted_port,
        originator_host,
        originator_port,
    } = req.op
    else {
        write_tcp_ack(
            send.get_mut(),
            false,
            Some("unexpected reverse tcp operation".to_owned()),
        )
        .await?;
        send.finish().context("finish unexpected reverse tcp ack")?;
        bail!("unexpected reverse tcp operation")
    };
    if accepted_host != bind_host || accepted_port != bind_port {
        write_tcp_ack(
            send.get_mut(),
            false,
            Some(format!(
                "unexpected reverse tcp listener {accepted_host}:{accepted_port}"
            )),
        )
        .await?;
        send.finish()
            .context("finish unexpected reverse tcp listener ack")?;
        bail!("unexpected reverse tcp listener {accepted_host}:{accepted_port}")
    }

    write_tcp_ack(send.get_mut(), true, None).await?;
    Ok(AcceptedTcpReverse {
        bind_host: accepted_host,
        bind_port: accepted_port,
        originator_host,
        originator_port,
        send: send.into_inner(),
        recv,
    })
}

async fn write_tcp_ack(send: &mut SendStream, ok: bool, error: Option<String>) -> Result<()> {
    let ack = TcpAck { ok, error };
    send.write_all(&postcard::to_stdvec(&ack).context("encode tcp ack")?)
        .await
        .context("write tcp ack")
}

fn tcp_v2_req(session: &PeerSession, op: TcpOp) -> TcpReqV2 {
    TcpReqV2 {
        preamble: StreamPreamble {
            peer_token: session.peer_token,
            alpn: String::from_utf8_lossy(ALPN_TCP_V2).into_owned(),
        },
        op,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpForwardStats {
    pub upstream_bytes: u64,
    pub downstream_bytes: u64,
}

pub async fn bind_local_forward_listener(local_addr: &str) -> Result<TcpListener> {
    TcpListener::bind(local_addr)
        .await
        .with_context(|| format!("bind local listener on {local_addr}"))
}

pub async fn run_local_forward(
    connection: Connection,
    session: PeerSession,
    local_addr: &str,
    remote_host: String,
    remote_port: u16,
) -> Result<()> {
    let listener = bind_local_forward_listener(local_addr).await?;
    run_local_forward_with_listener(
        listener,
        connection,
        session,
        local_addr.to_owned(),
        remote_host,
        remote_port,
    )
    .await
}

pub async fn run_local_forward_with_listener(
    listener: TcpListener,
    connection: Connection,
    session: PeerSession,
    local_addr: String,
    remote_host: String,
    remote_port: u16,
) -> Result<()> {
    run_local_forward_with_listener_logged(
        listener,
        connection,
        session,
        local_addr,
        remote_host,
        remote_port,
        true,
    )
    .await
}

pub async fn run_local_forward_with_listener_quiet(
    listener: TcpListener,
    connection: Connection,
    session: PeerSession,
    local_addr: String,
    remote_host: String,
    remote_port: u16,
) -> Result<()> {
    run_local_forward_with_listener_logged(
        listener,
        connection,
        session,
        local_addr,
        remote_host,
        remote_port,
        false,
    )
    .await
}

async fn run_local_forward_with_listener_logged(
    listener: TcpListener,
    connection: Connection,
    session: PeerSession,
    local_addr: String,
    remote_host: String,
    remote_port: u16,
    log_to_stderr: bool,
) -> Result<()> {
    loop {
        let (local, client_addr) = listener
            .accept()
            .await
            .context("accept local tcp connection")?;
        let local = PendingTcp::new(local);
        let connection = connection.clone();
        let session = session.clone();
        let remote_host = remote_host.clone();
        let local_addr = local_addr.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let open_line = format!(
                "[tcp -L {local_addr}] opened client={client_addr} -> remote {remote_host}:{remote_port}"
            );
            log_forward_line(log_to_stderr, &open_line);
            match forward_one(local, connection, session, &remote_host, remote_port).await {
                Ok(stats) => log_forward_line(
                    log_to_stderr,
                    &format_close_line(&local_addr, client_addr, started.elapsed(), stats),
                ),
                Err(err) => {
                    let err = crate::diagnostics::redact_text(&format!("{err:#}"));
                    let close_line = format!(
                        "[tcp -L {local_addr}] closed client={client_addr} after {}, error={err}",
                        format_duration(started.elapsed())
                    );
                    log_forward_line(log_to_stderr, &close_line);
                    tracing::debug!(%err, "tcp forwarding connection failed");
                }
            }
        });
    }
}

fn log_forward_line(log_to_stderr: bool, line: &str) {
    if log_to_stderr {
        eprintln!("{line}");
    } else {
        tracing::info!(message = line, "tcp forwarding event");
    }
}

async fn forward_one(
    local: PendingTcp,
    connection: Connection,
    session: PeerSession,
    remote_host: &str,
    remote_port: u16,
) -> Result<TcpForwardStats> {
    let (send, recv) = match open_tcp(&connection, &session, remote_host, remote_port).await {
        Ok(streams) => streams,
        Err(err) => {
            if err.is::<TcpRequestRejected>() {
                // A definite refusal is not an interrupted transfer.
                drop(local.into_inner());
            }
            return Err(err);
        }
    };
    let (upstream_bytes, downstream_bytes) = forward_tcp(local.into_inner(), send, recv).await?;
    Ok(TcpForwardStats {
        upstream_bytes,
        downstream_bytes,
    })
}

pub fn format_close_line(
    local_addr: &str,
    client_addr: SocketAddr,
    elapsed: Duration,
    stats: TcpForwardStats,
) -> String {
    format!(
        "[tcp -L {local_addr}] closed client={client_addr} after {}, up={} down={}",
        format_duration(elapsed),
        format_bytes(stats.upstream_bytes),
        format_bytes(stats.downstream_bytes)
    )
}

fn format_duration(elapsed: Duration) -> String {
    if elapsed.as_secs() >= 1 {
        format!("{:.1}s", elapsed.as_secs_f64())
    } else {
        format!("{}ms", elapsed.as_millis())
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    if bytes >= MIB {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use iroh::endpoint::{Connection, ReadError, RecvStream, SendStream};
    use tokio::io::AsyncReadExt;

    use crate::endpoint::Endpoint;
    use crate::test_util::pair;

    use super::{
        ALPN_TCP_V1, ALPN_TCP_V2, DeltaMode, PeerSession, TcpAck, TcpForwardStats, TcpOp, TcpReq,
        TcpReqV2, TcpRequestRejected, Version, bind_local_forward_listener, check_connect_ack,
        delta_version, finish_delta_open, format_close_line, open_delta_tcp, open_tcp,
        read_delta_mode, read_postcard_prefix, request_connect,
    };

    async fn connect_delta_test_pair(
        client: &Endpoint,
        server: &Endpoint,
    ) -> (Connection, Connection) {
        const TEST_ALPN: &[u8] = b"portl/test-delta-open";
        server.inner().set_alpns(vec![TEST_ALPN.to_vec()]);
        let (client, server) =
            tokio::join!(client.inner().connect(server.addr(), TEST_ALPN), async {
                server.inner().accept().await.unwrap().await.unwrap()
            });
        (client.unwrap(), server)
    }

    fn session(alpns: &[&[u8]]) -> PeerSession {
        PeerSession {
            peer_token: [0xa8; 16],
            effective_caps: crate::ticket::schema::Capabilities {
                presence: 0,
                shell: None,
                tcp: None,
                udp: None,
                fs: None,
                vpn: None,
                meta: None,
                unix: None,
            },
            server_time: 0,
            client_nonce_hash: [0; 16],
            supported_alpns: alpns
                .iter()
                .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
                .collect(),
        }
    }

    #[test]
    fn newest_exact_advertisement_wins_regardless_of_order() {
        let (v2, v3) = (Version::V2.alpn(), Version::V3.alpn());
        for (alpns, expected) in [
            (&[ALPN_TCP_V2, b"portl/tcp-delta/v30"][..], None),
            (&[v2, b"portl/tcp-delta/v30"][..], Some(Version::V2)),
            (&[v3][..], Some(Version::V3)),
            (&[v2, v3][..], Some(Version::V3)),
            (&[v3, v2][..], Some(Version::V3)),
        ] {
            assert_eq!(delta_version(&session(alpns)), expected);
        }
    }

    #[tokio::test]
    async fn delta_open_uses_only_the_requested_advertised_version_and_keeps_plain_bytes() {
        const BANNER: &[u8] = b"\x00\x01server banner";
        const REQUEST: &[u8] = b"\x01\x00client payload";
        const PEER_DETAIL: &str = "peer-supplied detail";

        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair().await.unwrap();
            let (client, server) = connect_delta_test_pair(&client, &server).await;
            let server_side = async {
                for (version, host, ok) in [
                    (Version::V2, "v2.test", true),
                    (Version::V3, "reject.test", false),
                    (Version::V3, "v3.test", true),
                    (Version::V3, "close.test", false),
                ] {
                    let (mut send, recv) = server.accept_bi().await.unwrap();
                    let (req, mut recv) = read_postcard_prefix::<TcpReq>(recv, 1024).await.unwrap();
                    assert_eq!(req.preamble.alpn.as_bytes(), version.alpn());
                    assert_eq!(req.preamble.peer_token, [0xa8; 16]);
                    assert_eq!(req.host, host);
                    if host == "close.test" {
                        server.close(0u32.into(), PEER_DETAIL.as_bytes());
                        break;
                    }
                    let mut bytes = postcard::to_stdvec(&TcpAck {
                        ok,
                        error: (!ok).then(|| PEER_DETAIL.to_owned()),
                    })
                    .unwrap();
                    if ok {
                        bytes.push(0);
                        bytes.extend_from_slice(BANNER);
                    }
                    send.write_all(&bytes).await.unwrap();
                    if ok {
                        let mut request = [0; REQUEST.len()];
                        recv.read_exact(&mut request).await.unwrap();
                        assert_eq!(request.as_slice(), REQUEST);
                    }
                    send.finish().unwrap();
                    if !ok {
                        assert_eq!(recv.read(&mut [0]).await.unwrap(), 0);
                    }
                }
            };
            let client_side = async {
                let v2_only = session(&[Version::V2.alpn()]);
                let both = session(&[Version::V2.alpn(), Version::V3.alpn()]);
                let err = open_delta_tcp(&client, &v2_only, "v2.test", 80, Version::V3)
                    .await
                    .unwrap_err();
                assert_eq!(err.to_string(), "peer did not advertise TCP delta support");

                for (version, host) in [(Version::V2, "v2.test"), (Version::V3, "v3.test")] {
                    if version == Version::V3 {
                        let err = open_delta_tcp(&client, &both, "reject.test", 80, version)
                            .await
                            .unwrap_err();
                        assert!(err.is::<TcpRequestRejected>());
                        assert_eq!(format!("{err:#}"), "tcp delta request rejected");
                    }
                    let offered = if version == Version::V2 {
                        &v2_only
                    } else {
                        &both
                    };
                    let (mut send, mut recv, mode) =
                        open_delta_tcp(&client, offered, host, 80, version)
                            .await
                            .unwrap();
                    assert_eq!(mode, DeltaMode::Plain);
                    let mut banner = [0; BANNER.len()];
                    recv.read_exact(&mut banner).await.unwrap();
                    assert_eq!(banner.as_slice(), BANNER);
                    send.write_all(REQUEST).await.unwrap();
                    send.finish().unwrap();
                    assert_eq!(recv.read(&mut [0]).await.unwrap(), 0);
                }
                let err = open_delta_tcp(&client, &both, "close.test", 80, Version::V3)
                    .await
                    .unwrap_err();
                assert_eq!(format!("{err:#}"), "open TCP delta stream failed");
            };
            tokio::join!(server_side, client_side);
        })
        .await
        .unwrap();
    }

    async fn accept_connect(server: &Connection, alpn: &[u8]) -> (SendStream, RecvStream) {
        let (send, recv) = server.accept_bi().await.unwrap();
        let (preamble, recv) = if alpn == ALPN_TCP_V2 {
            let (req, recv) = read_postcard_prefix::<TcpReqV2>(recv, 1024).await.unwrap();
            assert!(matches!(req.op, TcpOp::Connect { host, port: 80 } if host == "cancel.test"));
            (req.preamble, recv)
        } else {
            let (req, recv) = read_postcard_prefix::<TcpReq>(recv, 1024).await.unwrap();
            assert_eq!(req.host, "cancel.test");
            assert_eq!(req.port, 80);
            (req.preamble, recv)
        };
        assert_eq!(preamble.alpn.as_bytes(), alpn);
        let (recv, prefix) = recv.into_parts();
        assert!(prefix.is_empty());
        (send, recv)
    }

    async fn expect_upload_reset(mut recv: RecvStream) {
        let read = recv.read(&mut [0]).await;
        assert!(
            matches!(&read, Err(ReadError::Reset(_))),
            "expected QUIC reset instead of FIN, got {read:?}",
        );
    }

    #[tokio::test]
    async fn cancelling_before_connect_ack_resets_plain_and_delta_uploads() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair().await.unwrap();
            let (client, server) = connect_delta_test_pair(&client, &server).await;
            for alpn in [
                ALPN_TCP_V1,
                ALPN_TCP_V2,
                Version::V2.alpn(),
                Version::V3.alpn(),
            ] {
                let session = session(&[alpn]);
                let opening = async {
                    if let Some(version) = Version::from_alpn(alpn) {
                        open_delta_tcp(&client, &session, "cancel.test", 80, version)
                            .await
                            .map(drop)
                    } else {
                        open_tcp(&client, &session, "cancel.test", 80)
                            .await
                            .map(drop)
                    }
                };
                // Drop the open future only once the entire request has reached the peer.
                let (_reply, recv) = tokio::select! {
                    result = opening => panic!("open completed before ACK: {result:?}"),
                    accepted = accept_connect(&server, alpn) => accepted,
                };
                expect_upload_reset(recv).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_after_ack_before_delta_mode_resets_upload() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair().await.unwrap();
            let (client, server) = connect_delta_test_pair(&client, &server).await;
            for version in [Version::V2, Version::V3] {
                let alpn = version.alpn();
                let session = session(&[alpn]);
                let accept = async {
                    let (mut send, recv) = accept_connect(&server, alpn).await;
                    super::write_tcp_ack(&mut send, true, None).await.unwrap();
                    (send, recv)
                };
                // Wait for the client to consume the ACK, not merely for the peer to write it.
                let (opened, (_reply, peer_recv)) = tokio::join!(
                    request_connect(&client, &session, "cancel.test", 80, alpn),
                    accept,
                );
                let (send, recv) = opened.unwrap();
                tokio::select! {
                    biased;
                    result = finish_delta_open(send, recv) => panic!("open completed before mode: {result:?}"),
                    () = std::future::ready(()) => {}
                }
                expect_upload_reset(peer_recv).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn delta_mode_leaves_immediate_server_banner_intact() {
        for (byte, expected) in [(0, DeltaMode::Plain), (1, DeltaMode::Compressed)] {
            let bytes = [byte, 0, 1, b'X'];
            let mut buffered = &bytes[..];
            assert_eq!(read_delta_mode(&mut buffered).await.unwrap(), expected);
            assert_eq!(buffered, &[0, 1, b'X']);
        }
    }

    #[tokio::test]
    async fn invalid_or_missing_mode_is_not_a_plain_fallback() {
        for mut bytes in [&[][..], &[2][..], &[255][..]] {
            let err = read_delta_mode(&mut bytes).await.unwrap_err();
            assert!(!err.is::<TcpRequestRejected>());
        }
    }

    #[test]
    fn negative_connect_ack_is_typed_and_delta_does_not_echo_peer_text() {
        for alpn in [
            ALPN_TCP_V1,
            ALPN_TCP_V2,
            Version::V2.alpn(),
            Version::V3.alpn(),
        ] {
            let ack = TcpAck {
                ok: false,
                error: Some("peer detail".to_owned()),
            };
            let error = check_connect_ack(&ack, alpn).unwrap_err();
            assert!(error.is::<TcpRequestRejected>());
            assert_eq!(
                error.to_string().contains("peer detail"),
                Version::from_alpn(alpn).is_none()
            );
        }
    }

    #[tokio::test]
    async fn tcp_forward_listener_bind_fails_when_addr_is_in_use() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap().to_string();

        let err = bind_local_forward_listener(&addr)
            .await
            .expect_err("occupied local port should fail before session starts");
        assert!(err.to_string().contains("bind local listener"), "{err}");
    }

    #[test]
    fn tcp_close_line_includes_elapsed_and_byte_totals() {
        let client: SocketAddr = "127.0.0.1:52341".parse().unwrap();
        assert_eq!(
            format_close_line(
                "127.0.0.1:8080",
                client,
                Duration::from_millis(3200),
                TcpForwardStats {
                    upstream_bytes: 43 * 1024,
                    downstream_bytes: 181 * 1024,
                },
            ),
            "[tcp -L 127.0.0.1:8080] closed client=127.0.0.1:52341 after 3.2s, up=43 KiB down=181 KiB"
        );
    }
}
