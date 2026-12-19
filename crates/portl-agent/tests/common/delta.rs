use std::fmt::Write as _;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use iroh::endpoint::Connection;
use portl_core::delta::{self, History, Stats};
use portl_core::endpoint::Endpoint;
use portl_core::id::Identity;
use portl_core::net::tcp_client::open_delta_tcp;
use portl_core::net::{PeerSession, open_tcp, open_ticket_v1};
use portl_core::test_util::pair;
use portl_core::ticket::schema::MetaCaps;
use portl_proto::meta_v1::{ALPN_META_V1, MetaReq, MetaResp};
use portl_proto::wire::StreamPreamble;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{root_ticket, shutdown, start_agent, tcp_caps};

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
        let mut caps = tcp_caps(port, port);
        if allow_info {
            caps.presence |= 1 << 5;
            caps.meta = Some(MetaCaps {
                ping: false,
                info: true,
            });
        }
        let ticket = root_ticket(&self.operator, self.server.addr(), caps);
        let (connection, mut session) =
            open_ticket_v1(&self.client, &ticket, &[], &self.operator).await?;
        if session.effective_caps.meta.as_ref().is_some_and(|m| m.info) {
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
        }
        assert_eq!(session.supports_alpn(delta::ALPN), allow_info);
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
        let pump = match mode {
            Mode::Delta => {
                let (send, recv) =
                    open_delta_tcp(&peer.connection, &peer.session, HOST, port).await?;
                tokio::spawn(delta::client(
                    local,
                    send,
                    recv,
                    peer.history.clone(),
                    HOST,
                    port,
                ))
            }
            Mode::Raw | Mode::Chunk => {
                let (mut send, mut recv) =
                    open_tcp(&peer.connection, &peer.session, HOST, port).await?;
                // Mirror the CLI's raw forward_stream. The chunk control changes only
                // the client's QUIC -> TCP copy, not agent code or the protocol.
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(local);
                    let upload = async {
                        let bytes = copy(&mut read, &mut send).await?;
                        send.shutdown().await?;
                        Ok::<_, anyhow::Error>(bytes)
                    };
                    let download = async {
                        let bytes = if matches!(mode, Mode::Chunk) {
                            delta::chunk_copy(recv, &mut write).await?
                        } else {
                            copy(&mut recv, &mut write).await?
                        };
                        write.shutdown().await?;
                        Ok::<_, anyhow::Error>(bytes)
                    };
                    let (upstream_bytes, downstream_bytes) = tokio::try_join!(upload, download)?;
                    Ok(Stats {
                        upstream_bytes,
                        downstream_bytes,
                        framed_bytes: upstream_bytes,
                        raw_bytes: upstream_bytes,
                        ..Stats::default()
                    })
                })
            }
        };
        let (backend, _) = self.destination.accept().await?;
        Ok(Flow { app, backend, pump })
    }

    async fn stop(self, peer: Peer) -> Result<()> {
        shutdown(peer.connection, self.client, self.server, self.agent).await
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Raw,
    Chunk,
    Delta,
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

impl Flow {
    async fn http(&mut self, request: &[u8]) -> Result<Duration> {
        let mut received = vec![0; request.len()];
        let start = Instant::now();
        self.app.write_all(request).await?;
        self.backend.read_exact(&mut received).await?;
        ensure!(received == request, "HTTP request mismatch");
        self.backend.write_all(FIRST).await?;
        let first = self.app.read_u8().await?;
        let elapsed = start.elapsed();
        ensure!(first == FIRST[0], "response first byte mismatch");
        // A buffered-until-complete response deadlocks here, not a timing assertion.
        expect(&mut self.app, &FIRST[1..]).await?;
        self.backend.write_all(LAST).await?;
        expect(&mut self.app, LAST).await?;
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
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: example.invalid\r\n\
         Authorization: Bearer {caller}\r\nx-session-id: {session}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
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
        let mut a = rig.open(&peer, Mode::Delta).await?;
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

fn masked(opcode: u8, key: [u8; 4], text: &[u8]) -> Vec<u8> {
    let mut frame = vec![opcode];
    if text.len() < 126 {
        frame.push(0x80 | u8::try_from(text.len()).unwrap());
    } else {
        frame.push(0xfe);
        frame.extend_from_slice(&u16::try_from(text.len()).unwrap().to_be_bytes());
    }
    frame.extend_from_slice(&key);
    frame.extend(text.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    frame
}

#[tokio::test]
async fn websocket_mask_control_and_fragmentation() -> Result<()> {
    const UPGRADE: &[u8] = b"GET /stream HTTP/1.1\r\nHost: example.invalid\r\n\
        Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut ws = rig.open(&peer, Mode::Delta).await?;
        ws.app.write_all(UPGRADE).await?;
        expect(&mut ws.backend, UPGRADE).await?;
        ws.backend.write_all(SWITCH).await?;
        expect(&mut ws.app, SWITCH).await?;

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

#[tokio::test]
async fn requires_advertisement_and_permitted_destination() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let port = rig.destination.local_addr()?.port();
        let legacy = rig.connect(false).await?;
        // The live agent does support delta. A probe instead of a local refusal
        // would succeed here, even though this session could not discover it.
        assert!(
            open_delta_tcp(&legacy.connection, &legacy.session, HOST, port)
                .await
                .is_err()
        );
        let mut raw = rig.open(&legacy, Mode::Raw).await?;
        let upload = request(&messages(4), 1, CALLER, SESSION);
        raw.http(upload.as_bytes()).await?;
        raw.finish().await?;
        legacy.connection.close(0u32.into(), b"done");

        let peer = rig.connect(true).await?;
        let denied = TcpListener::bind((HOST, 0)).await?;
        let result = open_delta_tcp(
            &peer.connection,
            &peer.session,
            HOST,
            denied.local_addr()?.port(),
        )
        .await;
        let err = result.err().context("unpermitted TCP forward accepted")?;
        assert!(err.to_string().contains("rejected"));
        let mut invalid = peer.session.clone();
        invalid.peer_token[0] ^= 1;
        assert!(
            open_delta_tcp(&peer.connection, &invalid, HOST, port)
                .await
                .is_err()
        );
        rig.stop(peer).await
    })
    .await?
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

async fn profile(mode: Mode, name: &str) -> Result<()> {
    let rig = Rig::start().await?;
    let peer = rig.connect(true).await?;
    let prefix = messages(1024);
    for (phase, count) in [("cold", 1), ("warm", 100), ("warm_sibling", 100)] {
        let mut primary = rig.open(&peer, mode).await?;
        let mut sibling = if phase == "warm_sibling" {
            Some(rig.open(&peer, Mode::Raw).await?)
        } else {
            None
        };
        let mut ttft = Vec::with_capacity(count);
        let mut rtts = Vec::with_capacity(count);
        // Separate connection per mode. UDP counts include QUIC control/ACKs,
        // stream finish and any sibling bytes, but exclude setup and teardown.
        let before = peer.connection.stats();
        for turn in 0..count {
            let upload = request(&prefix, turn, CALLER, SESSION);
            let primary_turn = primary.http(upload.as_bytes());
            if let Some(echo) = &mut sibling {
                let (first, rtt) = tokio::try_join!(primary_turn, echo_probe(echo))?;
                ttft.push(first);
                rtts.push(rtt);
            } else {
                ttft.push(primary_turn.await?);
            }
        }
        let stats = primary.finish().await?;
        if let Some(echo) = sibling {
            echo.finish().await?;
        }
        let after = peer.connection.stats();
        let report = json!({
            "profile": "synthetic_loopback_iroh", "mode": name, "phase": phase, "n": count,
            "upload": stats.upstream_bytes, "framed": stats.framed_bytes,
            "independent": stats.independent, "deltas": stats.deltas,
            "udp_tx": after.udp_tx.bytes - before.udp_tx.bytes,
            "udp_rx": after.udp_rx.bytes - before.udp_rx.bytes,
            "ttfb_us_p50_p95_p99": percentiles(&mut ttft),
            "sibling_rtt_us_p50_p95_p99": (!rtts.is_empty()).then(|| percentiles(&mut rtts)),
        });
        println!("{report}");
    }
    rig.stop(peer).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "loopback profile: set PORTL_DELTA_BENCH=raw|chunk|delta|all"]
async fn loopback_profile() -> Result<()> {
    let selected = std::env::var("PORTL_DELTA_BENCH")?;
    ensure!(matches!(
        selected.as_str(),
        "raw" | "chunk" | "delta" | "all"
    ));
    for (name, mode) in [
        ("raw", Mode::Raw),
        ("chunk", Mode::Chunk),
        ("delta", Mode::Delta),
    ] {
        if selected == "all" || selected == name {
            timeout(Duration::from_secs(30), profile(mode, name)).await??;
        }
    }
    Ok(())
}
