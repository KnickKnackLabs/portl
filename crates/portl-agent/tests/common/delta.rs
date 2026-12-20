use std::fmt::Write as _;
use std::io::{ErrorKind, Write as _};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use iroh::endpoint::{Connection, ConnectionError};
use portl_agent::{AgentConfig, AgentMode, DiscoveryConfig, run_task};
use portl_core::delta::{self, History, Stats, Version};
use portl_core::endpoint::Endpoint;
use portl_core::id::Identity;
use portl_core::net::tcp_bridge::{PendingTcp, forward_tcp};
use portl_core::net::tcp_client::{DeltaMode, delta_version, open_delta_tcp};
use portl_core::net::{PeerSession, open_tcp, open_ticket_v1};
use portl_core::test_util::pair;
use portl_core::ticket::master::mint_master;
use portl_core::ticket::schema::{Capabilities, MetaCaps, PortlTicket};
use portl_proto::meta_v1::{ALPN_META_V1, MetaReq, MetaResp};
use portl_proto::tcp_v1::TcpReq;
use portl_proto::wire::StreamPreamble;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{root_ticket, shutdown, start_agent, tcp_caps};

#[path = "delta/stream.rs"]
mod stream;

const HOST: &str = "127.0.0.1";
const LIMIT: Duration = Duration::from_secs(15);
const SESSION: &str = "00000000-0000-4000-8000-000000000001";
const CALLER: &str = "synthetic-client-0000000000000001";

struct Rig {
    client: Endpoint,
    server: Endpoint,
    operator: Identity,
    agent: JoinHandle<Result<()>>,
    destination: TcpListener,
}

struct Peer {
    connection: Connection,
    session: PeerSession,
    history: History,
}

impl Rig {
    async fn start() -> Result<Self> {
        let (client, server) = pair().await?;
        let operator = Identity::new();
        let agent = start_agent(server.clone(), &operator).await?;
        Ok(Self {
            client,
            server,
            operator,
            agent,
            destination: TcpListener::bind((HOST, 0)).await?,
        })
    }

    async fn connect(&self, allow_info: bool) -> Result<Peer> {
        let port = self.destination.local_addr()?.port();
        let ticket = root_ticket(
            &self.operator,
            self.server.addr(),
            forwarding_caps(port, allow_info),
        );
        let (connection, mut session) =
            open_ticket_v1(&self.client, &ticket, &[], &self.operator).await?;
        if allow_info {
            discover(&connection, &mut session).await?;
        }
        for version in [Version::V2, Version::V3] {
            assert_eq!(session.supports_alpn(version.alpn()), allow_info);
        }
        assert_eq!(delta_version(&session), allow_info.then_some(Version::V3));
        Ok(Peer {
            connection,
            session,
            history: History::default(),
        })
    }

    async fn open(&self, peer: &Peer, mode: Mode) -> Result<Flow> {
        let port = self.destination.local_addr()?.port();
        let listener = TcpListener::bind((HOST, 0)).await?;
        let app = TcpStream::connect(listener.local_addr()?).await?;
        let (local, _) = listener.accept().await?;
        let local = PendingTcp::new(local);
        let pump = match mode {
            Mode::V2 | Mode::Delta => {
                let version = if matches!(mode, Mode::V2) {
                    Version::V2
                } else {
                    Version::V3
                };
                let (send, recv, selected) =
                    open_delta_tcp(&peer.connection, &peer.session, HOST, port, version).await?;
                assert_eq!(selected, DeltaMode::Compressed);
                tokio::spawn(delta::client(
                    local.into_inner(),
                    send,
                    recv,
                    peer.history.clone(),
                    HOST,
                    port,
                    version,
                ))
            }
            Mode::Raw => {
                let (send, recv) = open_tcp(&peer.connection, &peer.session, HOST, port).await?;
                let forward = forward_tcp(local.into_inner(), send, recv);
                tokio::spawn(async move { forward.await.map(plain_stats) })
            }
            Mode::Chunk => {
                let (mut send, recv) =
                    open_tcp(&peer.connection, &peer.session, HOST, port).await?;
                // Control: chunked reads only on the client's QUIC -> TCP leg.
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(local.into_inner());
                    let upload = async {
                        let bytes = copy(&mut read, &mut send).await?;
                        send.shutdown().await?;
                        Ok::<_, anyhow::Error>(bytes)
                    };
                    let download = async {
                        let bytes = delta::chunk_copy(recv, &mut write).await?;
                        write.shutdown().await?;
                        Ok::<_, anyhow::Error>(bytes)
                    };
                    tokio::try_join!(upload, download).map(plain_stats)
                })
            }
        };
        let (backend, _) = self.destination.accept().await?;
        Ok(Flow { app, backend, pump })
    }

    async fn stop(self, peer: Peer) -> Result<()> {
        shutdown(peer.connection, self.client, self.server, self.agent).await?;
        // All expected dials were accepted by open(). Check the backlog after
        // shutdown, when no retry can race this nonblocking accept.
        no_pending_dial(self.destination)
    }
}

fn forwarding_caps(port: u16, allow_info: bool) -> Capabilities {
    let mut caps = tcp_caps(port, port);
    if allow_info {
        caps.presence |= 1 << 5;
        caps.meta = Some(MetaCaps {
            ping: false,
            info: true,
        });
    }
    caps
}

async fn discover(connection: &Connection, session: &mut PeerSession) -> Result<()> {
    let preamble = StreamPreamble {
        peer_token: session.peer_token,
        alpn: std::str::from_utf8(ALPN_META_V1)?.to_owned(),
    };
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&postcard::to_stdvec(&(preamble, MetaReq::Info))?)
        .await?;
    send.finish()?;
    let response = recv.read_to_end(64 * 1024).await?;
    let MetaResp::Info {
        supported_alpns, ..
    } = postcard::from_bytes(&response)?
    else {
        bail!("expected Meta Info");
    };
    session.supported_alpns = supported_alpns;
    Ok(())
}

fn no_pending_dial(listener: TcpListener) -> Result<()> {
    let Err(error) = listener.into_std()?.accept() else {
        bail!("unexpected additional destination dial");
    };
    ensure!(error.kind() == ErrorKind::WouldBlock, "accept queue error");
    Ok(())
}

#[derive(Clone, Copy)]
enum Mode {
    Raw,
    Chunk,
    V2,
    Delta,
}

fn plain_stats((upstream_bytes, downstream_bytes): (u64, u64)) -> Stats {
    Stats {
        upstream_bytes,
        download_framed_bytes: downstream_bytes,
        downstream_bytes,
        framed_bytes: upstream_bytes,
        raw_bytes: upstream_bytes,
        ..Stats::default()
    }
}

struct Flow {
    app: TcpStream,
    backend: TcpStream,
    pump: JoinHandle<Result<Stats>>,
}

async fn expect(socket: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    let mut actual = vec![0; bytes.len()];
    socket.read_exact(&mut actual).await?;
    ensure!(actual == bytes, "TCP plaintext mismatch");
    Ok(())
}

const FIRST: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
    Transfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\n";
const LAST: &[u8] = b"e\r\ndata: [DONE]\n\n\r\n0\r\n\r\n";
const HEALTH: &[u8] = b"GET / HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: Caddy\r\n\r\n";
const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}";
const UPGRADE: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.invalid\r\n\
    Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Extensions: permessage-deflate\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

impl Flow {
    async fn http(&mut self, request: &[u8]) -> Result<Duration> {
        self.exchange(request, FIRST, LAST).await
    }

    async fn exchange(&mut self, request: &[u8], first: &[u8], rest: &[u8]) -> Result<Duration> {
        let mut received = vec![0; request.len()];
        let start = Instant::now();
        tokio::try_join!(
            self.app.write_all(request),
            self.backend.read_exact(&mut received)
        )?;
        self.backend.write_all(first).await?;
        let byte = self.app.read_u8().await?;
        let elapsed = start.elapsed();
        ensure!(received == request, "request mismatch");
        ensure!(byte == first[0], "response first byte mismatch");
        // Don't send the rest until the first event crosses the tunnel. Drain
        // both sockets concurrently for payloads larger than TCP buffers.
        expect(&mut self.app, &first[1..]).await?;
        if !rest.is_empty() {
            received.resize(rest.len(), 0);
            tokio::try_join!(
                self.backend.write_all(rest),
                self.app.read_exact(&mut received)
            )?;
            ensure!(received == rest, "response mismatch");
        }
        Ok(elapsed)
    }

    async fn finish(mut self) -> Result<Stats> {
        self.app.shutdown().await?;
        assert_eq!(self.backend.read(&mut [0]).await?, 0);
        self.backend.shutdown().await?;
        assert_eq!(self.app.read(&mut [0]).await?, 0);
        self.pump.await?
    }
}

fn messages(count: usize) -> String {
    let mut rng = StdRng::seed_from_u64(17);
    let mut text = String::new();
    for i in 0..count {
        write!(
            text,
            r#"{{"role":"user","content":"Explain sample {i} with value {:016x}."}},"#,
            rng.next_u64()
        )
        .unwrap();
    }
    text
}

fn request(prefix: &str, turn: usize, caller: &str, session: &str) -> String {
    let body = format!(
        r#"{{"model":"synthetic","stream":true,"messages":[{prefix}{{"role":"user","content":"Step {turn}"}}]}}"#
    );
    post(&body, turn, caller, session)
}

fn post(body: &str, turn: usize, caller: &str, session: &str) -> String {
    let headers = if turn.is_multiple_of(2) {
        "Content-Type: application/json\r\nconversation_id: synthetic-thread"
    } else {
        "Conversation_Id: synthetic-thread\r\ncontent-type: application/json"
    };
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: example.invalid\r\n\
         Authorization: Bearer {caller}\r\nsession_id: {session}\r\n{headers}\r\n\
         X-Request-Id: req-{turn}\r\nX-Codex-Turn-State: turn-{turn}\r\n\
         Idempotency-Key: key-{turn}\r\nX-Stainless-Retry-Count: {}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        turn % 3,
        body.len()
    )
}

#[tokio::test]
async fn http_pool_isolation_and_reconnect() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let prefix = messages(320);
        let first = request(&prefix, 1, CALLER, SESSION);
        let second = request(&prefix, 2, CALLER, SESSION);
        // A v2 sender and v3 sibling share the same authenticated reply history.
        let mut a = rig.open(&peer, Mode::V2).await?;
        let mut b = rig.open(&peer, Mode::Delta).await?;
        a.http(first.as_bytes()).await?;
        b.http(second.as_bytes()).await?;
        let warm = b.finish().await?;
        assert_eq!((warm.independent, warm.deltas), (0, 1));
        assert!(warm.framed_bytes < warm.upstream_bytes / 10);

        let rewritten = prefix.replace("sample 90 ", "revised sample 90 ");
        let third = request(&rewritten, 3, CALLER, SESSION);
        a.http(third.as_bytes()).await?;
        let stats = a.finish().await?;
        assert_eq!(stats.download_framed_bytes, stats.downstream_bytes);
        assert_eq!(stats.download_compressed_bytes, 0);
        assert_eq!((stats.independent, stats.deltas), (1, 1));
        assert_eq!(stats.upstream_bytes, (first.len() + third.len()) as u64);
        assert_eq!(
            stats.downstream_bytes,
            2 * (FIRST.len() + LAST.len()) as u64
        );

        for (caller, session) in [
            ("synthetic-client-0000000000000002", SESSION),
            (CALLER, "00000000-0000-4000-8000-000000000002"),
        ] {
            let mut other = rig.open(&peer, Mode::Delta).await?;
            let upload = request(&rewritten, 4, caller, session);
            other.http(upload.as_bytes()).await?;
            let stats = other.finish().await?;
            assert_eq!((stats.independent, stats.deltas), (1, 0));
        }

        peer.connection.close(0u32.into(), b"reconnect");
        let next = rig.connect(true).await?;
        let mut fresh = rig.open(&next, Mode::Delta).await?;
        fresh.http(third.as_bytes()).await?;
        let stats = fresh.finish().await?;
        assert_eq!((stats.independent, stats.deltas), (1, 0));
        rig.stop(next).await
    })
    .await?
}

#[tokio::test]
async fn pooled_health_small_post_and_response_recovery() -> Result<()> {
    // gzip of "{}"; its bytes must pass through, but not enter a dictionary.
    const GZIP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
        Content-Encoding: gzip\r\nContent-Length: 22\r\n\r\n\
        \x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\xae\x05\x00\x43\xbf\xa6\xa3\x02\x00\x00\x00";
    const BUSY: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n\
        Transfer-Encoding: chunked\r\nRetry-After: 1\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut pooled = rig.open(&peer, Mode::Delta).await?;
        let mut other = rig.open(&peer, Mode::Delta).await?;
        let prefix = messages(64);
        let chat = |turn| request(&prefix, turn, CALLER, SESSION);
        let tiny = post(r#"{"input":[]}"#, 2, CALLER, SESSION);

        pooled.exchange(HEALTH, OK, &[]).await?;
        pooled.http(chat(1).as_bytes()).await?;
        pooled.exchange(tiny.as_bytes(), OK, &[]).await?;
        pooled.exchange(chat(3).as_bytes(), GZIP, &[]).await?;
        other.exchange(tiny.as_bytes(), OK, &[]).await?;
        other.http(chat(4).as_bytes()).await?;
        let stats = other.finish().await?;
        assert_eq!((stats.independent, stats.deltas), (0, 1));

        // The failed turn used the last good base, but cannot become a base.
        // The next success starts cold, then warms the same keepalive socket.
        pooled.exchange(chat(5).as_bytes(), BUSY, &[]).await?;
        pooled.http(chat(6).as_bytes()).await?;
        pooled.http(chat(7).as_bytes()).await?;
        let stats = pooled.finish().await?;
        assert_eq!((stats.independent, stats.deltas), (2, 3));
        rig.stop(peer).await
    })
    .await?
}

fn masked(opcode: u8, key: [u8; 4], text: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(text.len() + 14);
    frame.push(opcode);
    if text.len() < 126 {
        frame.push(0x80 | u8::try_from(text.len()).unwrap());
    } else if let Ok(len) = u16::try_from(text.len()) {
        frame.push(0xfe);
        frame.extend_from_slice(&len.to_be_bytes());
    } else {
        frame.push(0xff);
        frame.extend_from_slice(&(text.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&key);
    frame.extend(text.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    frame
}

#[tokio::test]
async fn websocket_mask_control_and_fragmentation() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut ws = rig.open(&peer, Mode::Delta).await?;
        // The server declined the extension; subsequent text is not deflated.
        ws.exchange(UPGRADE, SWITCH, &[]).await?;

        let prefix = messages(200);
        let first = masked(0x81, [1, 2, 3, 4], format!("[{prefix}1]").as_bytes());
        let next = masked(0x81, [5, 6, 7, 8], format!("[{prefix}2]").as_bytes());
        let fragment = masked(0x01, [4, 3, 2, 1], b"first");
        let ping = masked(0x89, [8, 7, 6, 5], b"?");
        let continuation = masked(0x80, [9, 1, 2, 3], b"last");
        for frame in [&first, &fragment, &ping] {
            ws.app.write_all(frame).await?;
            expect(&mut ws.backend, frame).await?;
        }
        ws.backend.write_all(b"\x8a\x01?").await?;
        expect(&mut ws.app, b"\x8a\x01?").await?;
        for frame in [&continuation, &next] {
            ws.app.write_all(frame).await?;
            expect(&mut ws.backend, frame).await?;
        }
        let stats = ws.finish().await?;
        assert_eq!((stats.independent, stats.deltas), (1, 1));
        let raw = UPGRADE.len() + fragment.len() + ping.len() + continuation.len();
        assert_eq!(stats.raw_bytes, raw as u64);
        assert_eq!(
            stats.upstream_bytes,
            (raw + first.len() + next.len()) as u64
        );
        rig.stop(peer).await
    })
    .await?
}

const UPGRADE_PMD: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.invalid\r\n\
    Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const SWITCH_PMD: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n";

fn pmd_stored(text: &[u8]) -> Vec<u8> {
    // A non-final stored DEFLATE block, then the header of the empty
    // sync-flush block. PMD strips the last four flush bytes.
    let len = u16::try_from(text.len()).unwrap();
    let mut payload = Vec::with_capacity(text.len() + 6);
    payload.push(0);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&(!len).to_le_bytes());
    payload.extend_from_slice(text);
    payload.push(0);
    payload
}

fn server_pmd(wire: &mut Vec<u8>, text: &[u8]) {
    let payload = pmd_stored(text);
    let len = u16::try_from(payload.len()).unwrap();
    assert!(len >= 126);
    wire.extend_from_slice(&[0xc1, 126]);
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(&payload);
}

#[tokio::test]
async fn negotiated_pmd_reuses_opaque_prefix_across_controls() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut text =
            b"synthetic websocket text with a stable prefix and changing suffix.\n".repeat(272);
        let payload = pmd_stored(&text);
        let first = masked(0xc1, [1, 3, 5, 7], &payload);
        *text.last_mut().unwrap() = b'!';
        let next = masked(0xc1, [2, 4, 6, 8], &pmd_stored(&text));
        let timed_out = masked(0xc1, [9, 8, 7, 6], &pmd_stored(&vec![b'x'; text.len()]));
        let ping = masked(0x89, [4, 3, 2, 1], b"?");
        let pong_frame = b"\x8a\x01?";
        let mut switched = SWITCH_PMD.to_vec();
        server_pmd(&mut switched, &text[..1024]);
        let mut reply = Vec::new();
        server_pmd(&mut reply, &text);

        for mode in [Mode::V2, Mode::Delta] {
            let mut ws = rig.open(&peer, mode).await?;
            ws.app.set_nodelay(true)?;
            ws.backend.set_nodelay(true)?;
            // Response bytes immediately following the 101 are part of the
            // upgraded socket, unlike the handshake itself.
            ws.exchange(UPGRADE_PMD, &switched, &[]).await?;
            ws.app.write_all(&first).await?;
            expect(&mut ws.backend, &first).await?;
            ws.exchange(&ping, pong_frame, &[]).await?;
            // Do not supply the rest until the incomplete frame is passed
            // through. The bounded wait must leave the first M anchor intact.
            for part in [&timed_out[..32], &timed_out[32..]] {
                ws.app.write_all(part).await?;
                expect(&mut ws.backend, part).await?;
            }
            ws.exchange(&next, &reply, &[]).await?;
            let stats = ws.finish().await?;
            let raw = (UPGRADE_PMD.len() + ping.len() + timed_out.len()) as u64;
            assert_eq!(
                stats.upstream_bytes,
                raw + (first.len() + next.len()) as u64
            );
            match mode {
                Mode::V2 => {
                    assert_eq!((stats.masked_seeds, stats.masked_reused_bytes), (0, 0));
                    assert_eq!(stats.raw_bytes, stats.upstream_bytes);
                    assert_eq!(stats.download_framed_bytes, stats.downstream_bytes);
                }
                Mode::Delta => {
                    assert_eq!(
                        (stats.masked_seeds, stats.masked_reused_bytes),
                        (1, (payload.len() - 2) as u64)
                    );
                    assert_eq!(stats.raw_bytes, raw);
                    assert!(stats.download_compressed_bytes > 1024);
                    assert!(stats.download_framed_bytes < stats.downstream_bytes);
                }
                Mode::Raw | Mode::Chunk => unreachable!(),
            }
        }
        rig.stop(peer).await
    })
    .await?
}

fn response_head(content_type: &str, len: usize) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\n\r\n")
}

#[tokio::test]
async fn skipped_post_sse_scope_excludes_following_response() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut flow = rig.open(&peer, Mode::Delta).await?;
        let tiny = post(r#"{"input":[]}"#, 2, CALLER, SESSION);
        let events = b"data: synthetic event with a stable prefix\n\n".repeat(192);
        let sse = response_head("text/event-stream; charset=utf-8", events.len());
        flow.exchange(tiny.as_bytes(), sse.as_bytes(), &events)
            .await?;

        // The same highly compressible bytes must not be compressed in a
        // different reply type, even on this warm keep-alive socket.
        let opaque_body = events.repeat(2);
        let opaque = response_head("application/octet-stream", opaque_body.len());
        flow.exchange(HEALTH, opaque.as_bytes(), &opaque_body)
            .await?;
        let stats = flow.finish().await?;
        assert_eq!(stats.raw_bytes, (tiny.len() + HEALTH.len()) as u64);
        assert_eq!(
            stats.downstream_bytes,
            (sse.len() + events.len() + opaque.len() + opaque_body.len()) as u64
        );
        assert!((1..=events.len() as u64).contains(&stats.download_compressed_bytes));
        assert!(stats.download_framed_bytes < stats.downstream_bytes);
        rig.stop(peer).await
    })
    .await?
}

#[tokio::test]
async fn partial_sse_fin_and_stream_abort_do_not_damage_peer() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let tiny = post(r#"{"input":[]}"#, 2, CALLER, SESSION);
        let partial = b"data: synthetic event\n\n".repeat(192);
        let head = response_head("text/event-stream", partial.len() + 1);

        let mut truncated = rig.open(&peer, Mode::Delta).await?;
        truncated
            .exchange(tiny.as_bytes(), head.as_bytes(), &partial)
            .await?;
        truncated.backend.shutdown().await?;
        assert_eq!(truncated.app.read(&mut [0]).await?, 0);
        truncated.app.shutdown().await?;
        assert_eq!(truncated.backend.read(&mut [0]).await?, 0);
        let stats = truncated.pump.await??;
        assert_eq!(stats.downstream_bytes, (head.len() + partial.len()) as u64);
        assert!(stats.download_compressed_bytes > 0);

        let mut aborted = rig.open(&peer, Mode::Delta).await?;
        aborted
            .exchange(tiny.as_bytes(), head.as_bytes(), &partial)
            .await?;
        aborted.pump.abort();
        assert!(aborted.pump.await.unwrap_err().is_cancelled());
        let error = aborted.backend.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);

        let mut healthy = rig.open(&peer, Mode::Delta).await?;
        healthy.exchange(HEALTH, OK, &[]).await?;
        let stats = healthy.finish().await?;
        assert_eq!(stats.download_compressed_bytes, 0);
        rig.stop(peer).await
    })
    .await?
}

#[tokio::test]
async fn requires_advertisement_and_permitted_destination() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let port = rig.destination.local_addr()?.port();
        let legacy = rig.connect(false).await?;
        // The live agent does support delta. A probe instead of a local refusal
        // would succeed here, even though this session could not discover it.
        let mut old = legacy.session.clone();
        old.supported_alpns = vec!["portl/tcp-delta/v1".into()];
        assert_eq!(delta_version(&old), None);
        for version in [Version::V2, Version::V3] {
            for session in [&legacy.session, &old] {
                assert!(
                    open_delta_tcp(&legacy.connection, session, HOST, port, version)
                        .await
                        .is_err()
                );
            }
        }
        let mut raw = rig.open(&legacy, Mode::Raw).await?;
        let upload = request(&messages(4), 1, CALLER, SESSION);
        raw.http(upload.as_bytes()).await?;
        raw.finish().await?;
        legacy.connection.close(0u32.into(), b"done");

        let peer = rig.connect(true).await?;
        let denied = TcpListener::bind((HOST, 0)).await?;
        let mut v2_only = peer.session.clone();
        v2_only
            .supported_alpns
            .retain(|alpn| alpn.as_bytes() != Version::V3.alpn());
        assert_eq!(delta_version(&v2_only), Some(Version::V2));
        assert!(
            open_delta_tcp(&peer.connection, &v2_only, HOST, port, Version::V3)
                .await
                .is_err()
        );
        let mut invalid = peer.session.clone();
        invalid.peer_token[0] ^= 1;
        for version in [Version::V2, Version::V3] {
            let result = open_delta_tcp(
                &peer.connection,
                &peer.session,
                HOST,
                denied.local_addr()?.port(),
                version,
            )
            .await;
            let err = result.err().context("unpermitted TCP forward accepted")?;
            assert!(err.to_string().contains("rejected"));
            assert!(
                open_delta_tcp(&peer.connection, &invalid, HOST, port, version)
                    .await
                    .is_err()
            );
        }
        rig.stop(peer).await?;
        no_pending_dial(denied)
    })
    .await?
}

async fn with_gateway(
    check: impl AsyncFnOnce(&Rig, &PortlTicket, u16) -> Result<Connection>,
) -> Result<()> {
    timeout(LIMIT, async {
        let (client, server) = pair().await?;
        let destination = TcpListener::bind((HOST, 0)).await?;
        let port = destination.local_addr()?.port();
        let operator = Identity::new();
        let temp = tempfile::tempdir()?;
        let agent = run_task(AgentConfig {
            discovery: DiscoveryConfig::in_process(),
            trust_roots: vec![operator.verifying_key()],
            revocations_path: Some(temp.path().join("revocations.json")),
            endpoint: Some(server.clone()),
            mode: AgentMode::Gateway {
                upstream_url: format!("http://{HOST}:{port}"),
                upstream_host: HOST.to_owned(),
                upstream_port: port,
            },
            ..AgentConfig::default()
        })
        .await?;
        let ticket = mint_master(
            operator.signing_key(),
            server.addr(),
            forwarding_caps(port, true),
            b"synthetic-gateway-token".to_vec(),
            300,
            operator.verifying_key(),
        )?;
        let rig = Rig {
            client,
            server,
            operator,
            agent,
            destination,
        };
        let connection = check(&rig, &ticket, port).await?;
        shutdown(connection, rig.client, rig.server, rig.agent).await?;
        no_pending_dial(rig.destination)
    })
    .await?
}

#[tokio::test]
async fn gateway_denies_both_delta_preambles_before_dial() -> Result<()> {
    with_gateway(async |rig, ticket, port| {
        let reject = async |version: Version| {
            let (connection, mut session) =
                open_ticket_v1(&rig.client, ticket, &[], &rig.operator).await?;
            discover(&connection, &mut session).await?;
            assert_eq!(delta_version(&session), None);

            // Bypass only the client's discovery guard: the valid ticket and
            // upstream destination cannot get past gateway ALPN dispatch.
            let req = TcpReq {
                preamble: StreamPreamble {
                    peer_token: session.peer_token,
                    alpn: str::from_utf8(version.alpn())?.to_owned(),
                },
                host: HOST.to_owned(),
                port,
            };
            let (mut send, _recv) = connection.open_bi().await?;
            send.write_all(&postcard::to_stdvec(&req)?).await?;
            let ConnectionError::ApplicationClosed(close) = connection.closed().await else {
                bail!("expected gateway application close");
            };
            assert_eq!(close.error_code.into_inner(), 0x1004);
            Ok::<_, anyhow::Error>(connection)
        };
        reject(Version::V2).await?;
        reject(Version::V3).await
    })
    .await
}

#[tokio::test]
async fn gateway_tcp_v1_preserves_resets_during_and_after_header_rewrite() -> Result<()> {
    const PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\n";

    with_gateway(async |rig, ticket, port| {
        let (connection, session) = open_ticket_v1(&rig.client, ticket, &[], &rig.operator).await?;
        let (mut send, mut recv) = open_tcp(&connection, &session, HOST, port).await?;
        let (mut upstream, _) = rig.destination.accept().await?;
        send.write_all(
            b"GET / HTTP/1.1\r\nHost: example.invalid\r\nAuthorization: Bearer ignored\r\n\
              Connection: keep-alive\r\n\r\n",
        )
        .await?;
        expect(
            &mut upstream,
            b"GET / HTTP/1.1\r\nAuthorization: Bearer synthetic-gateway-token\r\n\
              Connection: close\r\nHost: example.invalid\r\n\r\n",
        )
        .await?;
        upstream.write_all(PREFIX).await?;
        let mut prefix = [0; PREFIX.len()];
        recv.read_exact(&mut prefix).await?;
        assert_eq!(&prefix, PREFIX);
        upstream.set_zero_linger()?;
        drop(upstream);
        let error = recv.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        drop(send);

        // The gateway has dialed, but must not forward an incomplete header block.
        let (mut send, _recv) = open_tcp(&connection, &session, HOST, port).await?;
        let (mut upstream, _) = rig.destination.accept().await?;
        send.write_all(b"GET / HTTP/1.1\r\nHost:").await?;
        send.reset(1_u32.into())?;
        let error = upstream.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        Ok(connection)
    })
    .await
}

fn percentiles(samples: &mut [Duration]) -> [u128; 3] {
    samples.sort_unstable();
    [50, 95, 99].map(|p| samples[(samples.len() * p).div_ceil(100) - 1].as_micros())
}

async fn echo_probe(flow: &mut Flow) -> Result<Duration> {
    const PAYLOAD: &[u8] = b"interactive";
    let start = Instant::now();
    flow.app.write_all(PAYLOAD).await?;
    expect(&mut flow.backend, PAYLOAD).await?;
    flow.backend.write_all(PAYLOAD).await?;
    expect(&mut flow.app, PAYLOAD).await?;
    Ok(start.elapsed())
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Cold,
    Warm,
    WarmSibling,
    Ws,
}

const SAMPLES: usize = 100;

fn server_frame(wire: &mut Vec<u8>, payload: &str) {
    assert!(payload.len() < 126);
    wire.extend_from_slice(&[0x81, u8::try_from(payload.len()).unwrap()]);
    wire.extend_from_slice(payload.as_bytes());
}

// Emit short token deltas, not the contiguous answer used by the next upload.
// The split after one event also exercises streaming before the final chunk.
fn streamed_reply(answer: &str, ws: bool) -> (Vec<u8>, usize) {
    let mut wire = Vec::with_capacity(answer.len() * 16);
    if !ws {
        wire.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
              Transfer-Encoding: chunked\r\n\r\n",
        );
    }
    let mut event = String::with_capacity(80);
    let mut split = 0;
    for token in answer.as_bytes().chunks(4) {
        let token = str::from_utf8(token).unwrap();
        event.clear();
        if ws {
            write!(
                event,
                r#"{{"type":"response.output_text.delta","delta":"{token}"}}"#
            )
            .unwrap();
            server_frame(&mut wire, &event);
        } else {
            write!(
                event,
                r#"data: {{"choices":[{{"delta":{{"content":"{token}"}}}}]}}"#
            )
            .unwrap();
            write!(wire, "{:x}\r\n{event}\n\n\r\n", event.len() + 2).unwrap();
        }
        if split == 0 {
            split = wire.len();
        }
    }
    if ws {
        server_frame(&mut wire, r#"{"type":"response.completed"}"#);
    } else {
        wire.extend_from_slice(LAST);
    }
    (wire, split)
}

struct Turn {
    upload: Vec<u8>,
    reply: Vec<u8>,
    split: usize,
}

impl Turn {
    fn new(phase: Phase, history: &mut String, turn: usize) -> Self {
        let ws = phase == Phase::Ws;
        if phase != Phase::Cold && turn == SAMPLES / 2 {
            let offset = history.find("sample 90 ").unwrap();
            history.insert_str(offset, "revised ");
        }
        let mut rng = StdRng::seed_from_u64(turn as u64);
        let start = history.len();
        write!(
            history,
            r#"{{"role":"user","content":"Compare runs at step {turn}."}}"#
        )
        .unwrap();
        let upload = if ws {
            let body =
                format!(r#"{{"type":"response.create","model":"synthetic","input":[{history}]}}"#);
            masked(0x81, rng.next_u32().to_be_bytes(), body.as_bytes())
        } else {
            let body = format!(r#"{{"model":"synthetic","stream":true,"messages":[{history}]}}"#);
            let cold_session;
            let session = if phase == Phase::Cold {
                cold_session = format!("00000000-0000-4000-8000-{turn:012}");
                &cold_session
            } else {
                SESSION
            };
            post(&body, turn, CALLER, session).into_bytes()
        };

        // Usually ~2 KiB of new text. One larger turn overflows the 256 KiB
        // SSE history tail while keeping the entire conversation well bounded.
        let lines = if turn == 3 * SAMPLES / 4 { 384 } else { 36 };
        let mut answer = String::with_capacity(lines * 64);
        for i in 0..lines {
            write!(
                answer,
                "Run {turn}.{i}: compare {:016x} against {:016x}. ",
                rng.next_u64(),
                rng.next_u64()
            )
            .unwrap();
        }
        let (reply, split) = streamed_reply(&answer, ws);
        if phase == Phase::Cold {
            history.truncate(start);
        } else {
            write!(history, r#",{{"role":"assistant","content":"{answer}"}},"#).unwrap();
        }
        Self {
            upload,
            reply,
            split,
        }
    }

    async fn run(&self, flow: &mut Flow) -> Result<Duration> {
        let (first, rest) = self.reply.split_at(self.split);
        flow.exchange(&self.upload, first, rest).await
    }
}

async fn profile_phase(mode: Mode, name: &str, phase: Phase) -> Result<()> {
    // A fresh QUIC connection per phase keeps sibling traffic (including late
    // ACKs) out of every primary-only sample. Cold means cold request history,
    // not a QUIC handshake; each of those turns uses a new session.
    let rig = Rig::start().await?;
    let peer = rig.connect(true).await?;
    let mut history = messages(1024);
    let warm = matches!(phase, Phase::Warm | Phase::WarmSibling);
    if warm {
        let mut seed = rig.open(&peer, mode).await?;
        Turn::new(phase, &mut history, 0).run(&mut seed).await?;
        seed.finish().await?;
    }
    let mut primary = rig.open(&peer, mode).await?;
    let mut sibling = if phase == Phase::WarmSibling {
        Some(rig.open(&peer, Mode::Raw).await?)
    } else {
        None
    };
    let mut ttfb = Vec::with_capacity(SAMPLES);
    let mut rtts = Vec::new();
    let mut health_gets = 0;
    // UDP includes connection control and ACKs. Measure application traffic
    // (including health, tiny POST, WS upgrade), not stream open or finish.
    // TTFB and sibling RTT sample only the full chat turns.
    let before = peer.connection.stats();
    if phase == Phase::Ws {
        primary.exchange(UPGRADE, SWITCH, &[]).await?;
    }
    for i in 1..=SAMPLES {
        if warm && (i - 1).is_multiple_of(20) {
            primary.exchange(HEALTH, OK, &[]).await?;
            health_gets += 1;
        }
        if warm && i == SAMPLES / 3 {
            let tiny = post(r#"{"input":[]}"#, i + SAMPLES, CALLER, SESSION);
            primary.exchange(tiny.as_bytes(), OK, &[]).await?;
        }
        let turn = Turn::new(phase, &mut history, i);
        if let Some(echo) = &mut sibling {
            let (first, rtt) = tokio::try_join!(turn.run(&mut primary), echo_probe(echo))?;
            ttfb.push(first);
            rtts.push(rtt);
        } else {
            ttfb.push(turn.run(&mut primary).await?);
        }
    }
    let after = peer.connection.stats();
    let stats = primary.finish().await?;
    if let Some(echo) = sibling {
        echo.finish().await?;
    }
    if matches!(mode, Mode::V2 | Mode::Delta) {
        let cold = match phase {
            Phase::Cold => SAMPLES as u64,
            Phase::Warm | Phase::WarmSibling => 0,
            Phase::Ws => 1,
        };
        assert_eq!(
            (stats.independent, stats.deltas),
            (cold, SAMPLES as u64 - cold)
        );
    }
    let report = json!({
        "profile": "synthetic_loopback_iroh", "mode": name, "phase": phase, "n": ttfb.len(),
        "upload": stats.upstream_bytes, "download": stats.downstream_bytes,
        "framed": stats.framed_bytes, "independent": stats.independent, "deltas": stats.deltas,
        "health_gets": health_gets, "tiny_posts": usize::from(warm),
        "download_framed": stats.download_framed_bytes,
        "download_compressed": stats.download_compressed_bytes,
        "download_records": stats.download_records,
        "prefix_rewrites": usize::from(phase != Phase::Cold),
        "udp_scope": if rtts.is_empty() { "primary_only_connection" } else { "primary_and_sibling_connection" },
        "udp_tx": after.udp_tx.bytes - before.udp_tx.bytes,
        "udp_rx": after.udp_rx.bytes - before.udp_rx.bytes,
        "ttfb_us_p50_p95_p99": percentiles(&mut ttfb),
        "sibling_n": rtts.len(),
        "sibling_rtt_us_p50_p95_p99": (!rtts.is_empty()).then(|| percentiles(&mut rtts)),
    });
    println!("{report}");
    rig.stop(peer).await
}

async fn profile(mode: Mode, name: &str) -> Result<()> {
    for phase in [Phase::Cold, Phase::Warm, Phase::WarmSibling, Phase::Ws] {
        profile_phase(mode, name, phase).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "loopback profile: set PORTL_DELTA_BENCH=raw|chunk|v2|delta|all"]
async fn loopback_profile() -> Result<()> {
    let selected = std::env::var("PORTL_DELTA_BENCH")?;
    ensure!(matches!(
        selected.as_str(),
        "raw" | "chunk" | "v2" | "delta" | "all"
    ));
    for (name, mode) in [
        ("raw", Mode::Raw),
        ("chunk", Mode::Chunk),
        ("v2", Mode::V2),
        ("delta", Mode::Delta),
    ] {
        if selected == "all" || selected == name {
            timeout(Duration::from_secs(30), profile(mode, name)).await??;
        }
    }
    Ok(())
}
