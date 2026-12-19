use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, SendStream};
use portl_core::delta::{self, History};
use portl_core::net::stream_priority;
use portl_core::net::tcp_client::DeltaMode;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::audit;
use crate::caps_enforce::{tcp_listen_permits, tcp_permits};
use crate::session::Session;
use crate::stream_io::BufferedRecv;

const MAX_TCP_REQ_BYTES: usize = 64 * 1024;
// Idle authenticated connections can retain dictionaries after all streams close.
static DELTA_STREAMS: Semaphore = Semaphore::const_new(64);
static DELTA_HISTORIES: Semaphore = Semaphore::const_new(8);

#[derive(Default)]
pub(crate) struct DeltaSession<'a> {
    resident: OnceLock<ResidentHistory<'a>>,
}

struct ResidentHistory<'a> {
    history: History,
    _permit: SemaphorePermit<'a>,
}

enum Admission<'a> {
    Plain,
    Compressed {
        history: &'a History,
        _stream: SemaphorePermit<'a>,
    },
}

impl Admission<'_> {
    fn mode(&self) -> DeltaMode {
        match self {
            Self::Plain => DeltaMode::Plain,
            Self::Compressed { .. } => DeltaMode::Compressed,
        }
    }
}

impl<'a> DeltaSession<'a> {
    fn admit(&self, streams: &'a Semaphore, histories: &'a Semaphore) -> Admission<'_> {
        let Ok(stream) = streams.try_acquire() else {
            return Admission::Plain;
        };
        // Never cache a failed reservation. A later stream may find space.
        let resident = if let Some(resident) = self.resident.get() {
            resident
        } else {
            let Ok(permit) = histories.try_acquire() else {
                return Admission::Plain;
            };
            self.resident.get_or_init(|| ResidentHistory {
                history: History::default(),
                _permit: permit,
            })
        };
        Admission::Compressed {
            history: &resident.history,
            _stream: stream,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TcpReqBody {
    host: String,
    port: u16,
}

pub(crate) async fn serve_stream(
    connection: Connection,
    session: Session,
    send: SendStream,
    mut recv: BufferedRecv,
    preamble: portl_proto::wire::StreamPreamble,
    delta_session: &DeltaSession<'_>,
) -> Result<()> {
    if preamble.peer_token != session.peer_token {
        bail!("invalid tcp preamble")
    }

    let alpn = preamble.alpn.as_bytes();
    if alpn == portl_proto::tcp_v2::ALPN_TCP_V2 {
        return serve_v2(connection, session, send, recv, preamble).await;
    }
    let delta_stream = if alpn == portl_proto::tcp_v1::ALPN_TCP_V1 {
        None
    } else {
        let version = delta::Version::from_alpn(alpn).context("invalid tcp preamble")?;
        Some((delta_session, version))
    };
    let body = recv
        .read_frame::<TcpReqBody>(MAX_TCP_REQ_BYTES)
        .await?
        .context("missing tcp request")?;
    serve_connect(session, send, recv, preamble, body, delta_stream).await
}

async fn serve_v2(
    connection: Connection,
    session: Session,
    send: SendStream,
    mut recv: BufferedRecv,
    preamble: portl_proto::wire::StreamPreamble,
) -> Result<()> {
    let tail = recv
        .read_frame::<portl_proto::tcp_v2::TcpReqV2Tail>(MAX_TCP_REQ_BYTES)
        .await?
        .context("missing tcp v2 request")?;
    let req = portl_proto::tcp_v2::TcpReqV2::new(preamble, tail);
    match req.op {
        portl_proto::tcp_v2::TcpOp::Connect { host, port } => {
            let body = TcpReqBody { host, port };
            serve_connect(session, send, recv, req.preamble, body, None).await
        }
        portl_proto::tcp_v2::TcpOp::Listen {
            bind_host,
            bind_port,
        } => serve_listen(connection, session, send, recv, bind_host, bind_port).await,
        portl_proto::tcp_v2::TcpOp::Accepted { .. } => {
            let mut send = send;
            write_ack(
                &mut send,
                Err("client may not send tcp accepted requests".to_owned()),
            )
            .await?;
            send.finish().context("finish invalid tcp accepted ack")
        }
    }
}

async fn serve_connect(
    session: Session,
    mut send: SendStream,
    recv: BufferedRecv,
    preamble: portl_proto::wire::StreamPreamble,
    body: TcpReqBody,
    delta_stream: Option<(&DeltaSession<'_>, delta::Version)>,
) -> Result<()> {
    stream_priority::apply(&send, stream_priority::forward());
    let req = portl_proto::tcp_v1::TcpReq {
        preamble,
        host: body.host,
        port: body.port,
    };

    if let Err(error) = tcp_permits(&session.caps, &req) {
        write_ack(&mut send, Err(error.to_owned())).await?;
        send.finish().context("finish rejected tcp ack")?;
        return Ok(());
    }

    // Choose once, before the only dial. A busy agent bridges this same stream as TCP.
    let admission = delta_stream
        .map(|(session, version)| (session.admit(&DELTA_STREAMS, &DELTA_HISTORIES), version));

    let tcp = match TcpStream::connect((req.host.as_str(), req.port)).await {
        Ok(tcp) => tcp,
        Err(err) => {
            let error = if delta_stream.is_some() {
                "tcp connect failed".to_owned()
            } else {
                err.to_string()
            };
            write_ack(&mut send, Err(error)).await?;
            send.finish().context("finish failed tcp ack")?;
            return Ok(());
        }
    };

    audit::tcp_connect(&session, &req.host, req.port);
    write_ack(
        &mut send,
        Ok(admission.as_ref().map(|(admission, _)| admission.mode())),
    )
    .await?;
    let result = match admission {
        Some((Admission::Compressed { history, _stream }, version)) => {
            delta::agent(
                tcp,
                send,
                recv,
                history.clone(),
                &req.host,
                req.port,
                version,
            )
            .await
        }
        Some((Admission::Plain, _)) | None => copy_bidirectional_tcp(tcp, send, recv).await,
    };
    audit::tcp_disconnect(&session, &req.host, req.port);
    result
}

async fn serve_listen(
    connection: Connection,
    session: Session,
    mut send: SendStream,
    recv: BufferedRecv,
    bind_host: String,
    bind_port: u16,
) -> Result<()> {
    stream_priority::apply(&send, stream_priority::forward());
    if let Err(error) = tcp_listen_permits(&session.caps, &bind_host, bind_port) {
        write_listen_ack(&mut send, false, Some(error.to_owned()), None).await?;
        send.finish().context("finish rejected tcp listen ack")?;
        return Ok(());
    }
    let listener = match TcpListener::bind((bind_host.as_str(), bind_port)).await {
        Ok(listener) => listener,
        Err(err) => {
            write_listen_ack(&mut send, false, Some(err.to_string()), None).await?;
            send.finish().context("finish failed tcp listen ack")?;
            return Ok(());
        }
    };
    let bound_port = listener.local_addr()?.port();
    write_listen_ack(&mut send, true, None, Some(bound_port)).await?;

    let mut control_task = tokio::spawn(wait_for_control_close(recv));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (tcp, originator) = accepted.context("accept tcp listener connection")?;
                let connection = connection.clone();
                let session = session.clone();
                let bind_host = bind_host.clone();
                tokio::spawn(async move {
                    if let Err(err) = forward_accepted(connection, session, bind_host, bound_port, tcp, originator).await {
                        tracing::debug!(%err, "tcp reverse forwarding connection failed");
                    }
                });
            }
            result = &mut control_task => {
                result.context("join tcp listen control task")??;
                break;
            }
        }
    }
    Ok(())
}

async fn forward_accepted(
    connection: Connection,
    session: Session,
    bind_host: String,
    bind_port: u16,
    tcp: TcpStream,
    originator: std::net::SocketAddr,
) -> Result<()> {
    let (mut send, recv) = connection
        .open_bi()
        .await
        .context("open reverse tcp stream")?;
    let req = portl_proto::tcp_v2::TcpReqV2 {
        preamble: portl_proto::wire::StreamPreamble {
            peer_token: session.peer_token,
            alpn: String::from_utf8_lossy(portl_proto::tcp_v2::ALPN_TCP_V2).into_owned(),
        },
        op: portl_proto::tcp_v2::TcpOp::Accepted {
            bind_host,
            bind_port,
            originator_host: originator.ip().to_string(),
            originator_port: originator.port(),
        },
    };
    send.write_all(&postcard::to_stdvec(&req).context("encode reverse tcp request")?)
        .await
        .context("write reverse tcp request")?;
    let mut recv = BufferedRecv::new(recv, Vec::new());
    let ack = recv
        .read_frame::<portl_proto::tcp_v1::TcpAck>(MAX_TCP_REQ_BYTES)
        .await?
        .context("missing reverse tcp ack")?;
    if !ack.ok {
        bail!(
            "reverse tcp request rejected: {}",
            ack.error.unwrap_or_else(|| "unknown error".to_owned())
        );
    }

    copy_bidirectional_tcp(tcp, send, recv).await
}

async fn copy_bidirectional_tcp(
    tcp: TcpStream,
    mut send: SendStream,
    mut recv: BufferedRecv,
) -> Result<()> {
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upstream = async {
        copy(&mut recv, &mut tcp_write)
            .await
            .context("copy quic->tcp")?;
        tcp_write.shutdown().await.context("shutdown tcp write")?;
        Ok::<_, anyhow::Error>(())
    };
    let downstream = async {
        copy(&mut tcp_read, &mut send)
            .await
            .context("copy tcp->quic")?;
        send.finish().context("finish tcp stream")?;
        Ok::<_, anyhow::Error>(())
    };

    tokio::try_join!(upstream, downstream)?;
    Ok(())
}

async fn wait_for_control_close(mut recv: BufferedRecv) -> Result<()> {
    let mut buf = [0_u8; 1];
    while recv.read(&mut buf).await? > 0 {}
    Ok(())
}

fn encode_ack(outcome: Result<Option<DeltaMode>, String>) -> Result<Vec<u8>> {
    let (ok, error, mode) = match outcome {
        Ok(mode) => (true, None, mode),
        Err(error) => (false, Some(error), None),
    };
    let ack = portl_proto::tcp_v1::TcpAck { ok, error };
    let mut bytes = postcard::to_stdvec(&ack).context("encode tcp ack")?;
    if let Some(mode) = mode {
        bytes.push(mode as u8);
    }
    Ok(bytes)
}

async fn write_ack(
    send: &mut SendStream,
    outcome: Result<Option<DeltaMode>, String>,
) -> Result<()> {
    send.write_all(&encode_ack(outcome)?)
        .await
        .context("write tcp ack")
}

async fn write_listen_ack(
    send: &mut SendStream,
    ok: bool,
    error: Option<String>,
    bound_port: Option<u16>,
) -> Result<()> {
    let ack = portl_proto::tcp_v2::TcpListenAck {
        ok,
        error,
        bound_port,
    };
    send.write_all(&postcard::to_stdvec(&ack).context("encode tcp listen ack")?)
        .await
        .context("write tcp listen ack")
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::task::Poll;
    use std::time::Duration;

    use portl_core::delta::Version;
    use portl_core::test_util::pair;
    use portl_core::ticket::schema::{Capabilities, PortRule};
    use portl_proto::tcp_v1::{TcpAck, TcpReq};
    use portl_proto::wire::StreamPreamble;
    use tokio::net::TcpListener;
    use tokio::sync::Semaphore;

    use super::{DeltaMode, DeltaSession, Session, encode_ack, serve_stream};
    use crate::stream_io::read_postcard_prefix;

    #[test]
    fn stream_pressure_selects_plain_without_reserving_a_history() {
        let streams = Semaphore::new(1);
        let histories = Semaphore::new(2);
        let first = DeltaSession::default();
        let next = DeltaSession::default();
        let active = first.admit(&streams, &histories);
        assert_eq!(active.mode(), DeltaMode::Compressed);
        let busy = next.admit(&streams, &histories);
        let bytes = encode_ack(Ok(Some(busy.mode()))).unwrap();
        let (ack, mode) = postcard::take_from_bytes::<TcpAck>(&bytes).unwrap();
        assert!(ack.ok);
        assert_eq!(mode, &[0]);
        assert_eq!(histories.available_permits(), 1);
        drop(active);
        assert_eq!(
            next.admit(&streams, &histories).mode(),
            DeltaMode::Compressed
        );
    }

    #[test]
    fn resident_permit_is_shared_until_the_last_connection_or_stream_owner_drops() {
        let streams = Semaphore::new(2);
        let histories = Semaphore::new(1);
        let connection = Arc::new(DeltaSession::default());
        let next = DeltaSession::default();
        let owner = Arc::clone(&connection);
        let active = owner.admit(&streams, &histories);
        assert_eq!(active.mode(), DeltaMode::Compressed);
        assert_eq!(
            connection.admit(&streams, &histories).mode(),
            DeltaMode::Compressed
        );
        drop(connection);
        assert_eq!(next.admit(&streams, &histories).mode(), DeltaMode::Plain);
        drop(active);
        assert_eq!(streams.available_permits(), 2);
        assert_eq!(next.admit(&streams, &histories).mode(), DeltaMode::Plain);
        drop(owner);
        assert_eq!(
            next.admit(&streams, &histories).mode(),
            DeltaMode::Compressed
        );
    }

    #[tokio::test]
    async fn both_delta_versions_enforce_tcp_caps_before_dial() {
        const TEST_ALPN: &[u8] = b"portl/test-delta-caps";
        const HOST: &str = "127.0.0.1";

        tokio::time::timeout(Duration::from_secs(5), async {
            let target = TcpListener::bind((HOST, 0)).await.unwrap();
            let port = target.local_addr().unwrap().port();
            let session = Session {
                peer_token: [0xa8; 16],
                caps: Capabilities {
                    presence: 0b0000_0010,
                    shell: None,
                    tcp: Some(vec![PortRule {
                        host_glob: HOST.to_owned(),
                        port_min: port - 1,
                        port_max: port - 1,
                    }]),
                    udp: None,
                    fs: None,
                    vpn: None,
                    meta: None,
                    unix: None,
                },
                ticket_id: [0; 16],
                ticket_chain_ids: Vec::new(),
                caller_endpoint_id: [0; 32],
                ticket_issuer_id: [0; 32],
                ticket_holder_id: None,
                bearer: None,
            };
            let (client, server) = pair().await.unwrap();
            server.inner().set_alpns(vec![TEST_ALPN.to_vec()]);
            let (client, server) =
                tokio::join!(client.inner().connect(server.addr(), TEST_ALPN), async {
                    server.inner().accept().await.unwrap().await.unwrap()
                },);
            let client = client.unwrap();
            let delta_session = DeltaSession::default();
            for version in [Version::V2, Version::V3] {
                let (mut send, mut recv) = client.open_bi().await.unwrap();
                let req = TcpReq {
                    preamble: StreamPreamble {
                        peer_token: session.peer_token,
                        alpn: String::from_utf8_lossy(version.alpn()).into_owned(),
                    },
                    host: HOST.to_owned(),
                    port,
                };
                send.write_all(&postcard::to_stdvec(&req).unwrap())
                    .await
                    .unwrap();
                send.finish().unwrap();
                let (send, server_recv) = server.accept_bi().await.unwrap();
                let (preamble, server_recv) =
                    read_postcard_prefix(server_recv, 1024).await.unwrap();
                serve_stream(
                    server.clone(),
                    session.clone(),
                    send,
                    server_recv,
                    preamble,
                    &delta_session,
                )
                .await
                .unwrap();
                let bytes = recv.read_to_end(1024).await.unwrap();
                let (ack, tail) = postcard::take_from_bytes::<TcpAck>(&bytes).unwrap();
                assert!(!ack.ok);
                assert_eq!(
                    ack.error.as_deref(),
                    Some("destination not permitted by ticket")
                );
                assert!(tail.is_empty(), "rejected ACK must not carry a mode byte");
                assert!(poll_fn(|cx| Poll::Ready(target.poll_accept(cx).is_pending())).await);
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn only_successful_delta_acks_carry_a_mode() {
        let legacy = encode_ack(Ok(None)).unwrap();
        let (ack, tail) = postcard::take_from_bytes::<TcpAck>(&legacy).unwrap();
        assert!(ack.ok && tail.is_empty());
        let compressed = encode_ack(Ok(Some(DeltaMode::Compressed))).unwrap();
        assert_eq!(compressed.strip_prefix(legacy.as_slice()), Some(&[1][..]));
        let rejected = encode_ack(Err("denied".to_owned())).unwrap();
        let (ack, tail) = postcard::take_from_bytes::<TcpAck>(&rejected).unwrap();
        assert!(!ack.ok && tail.is_empty());
        assert_eq!(ack.error.as_deref(), Some("denied"));
    }
}
