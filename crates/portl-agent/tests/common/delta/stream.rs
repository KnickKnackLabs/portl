use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use portl_core::delta::Stats;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant as Deadline, sleep_until, timeout};

use super::{
    CALLER, Flow, HEALTH, LIMIT, Mode, OK, Peer, Rig, SESSION, SWITCH, UPGRADE, expect, masked,
    messages, percentiles, request,
};

const SSE_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
    Transfer-Encoding: chunked\r\n\r\n";
const SSE_END: &[u8] = b"0\r\n\r\n";
const UNKEYED: &[u8] = b"POST /v1/chat/completions HTTP/1.1\r\nHost: example.invalid\r\n\
    Content-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"stream\":true}";
// One gzip member containing `data: [DONE]\n\n`.
const GZIP_SSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
    Content-Encoding: gzip\r\nContent-Length: 34\r\n\r\n\
    \x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x13\x4b\x49\x2c\x49\xb4\x52\x88\x76\xf1\
    \xf7\x73\x8d\xe5\xe2\x02\x00\x1c\xed\xc8\xaf\x0e\x00\x00\x00";

fn chunk(payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(payload.len() + 10);
    write!(bytes, "{:x}\r\n", payload.len()).unwrap();
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(b"\r\n");
    bytes
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(payload.len() + 4);
    bytes.push(opcode);
    if payload.len() < 126 {
        bytes.push(u8::try_from(payload.len()).unwrap());
    } else {
        bytes.push(126);
        bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    }
    bytes.extend_from_slice(payload);
    bytes
}

async fn upload(flow: &mut Flow, bytes: &[u8]) -> Result<()> {
    let send = async {
        flow.app.write_all(bytes).await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(send, expect(&mut flow.backend, bytes))?;
    Ok(())
}

async fn download(flow: &mut Flow, bytes: &[u8]) -> Result<()> {
    flow.backend.write_all(bytes).await?;
    expect(&mut flow.app, bytes).await
}

#[tokio::test]
async fn sse_first_and_partial_events_cross_before_more_bytes() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut flow = rig.open(&peer, Mode::Delta).await?;
        upload(&mut flow, UNKEYED).await?;
        download(&mut flow, SSE_HEAD).await?;

        let first = chunk(format!("data: {}\n\n", "first token ".repeat(40)).as_bytes());
        let second = chunk(format!("data: {}\n\n", "second token ".repeat(30)).as_bytes());
        let (partial, rest) = second.split_at(120);
        // The next write is impossible until the preceding bytes reached the app.
        download(&mut flow, &first)
            .await
            .context("first SSE event withheld")?;
        download(&mut flow, partial)
            .await
            .context("partial SSE event withheld")?;
        flow.app.shutdown().await?;
        assert_eq!(flow.backend.read(&mut [0]).await?, 0);
        download(&mut flow, rest).await?;
        download(&mut flow, SSE_END).await?;
        flow.backend.shutdown().await?;
        assert_eq!(flow.app.read(&mut [0]).await?, 0);
        let stats = flow.pump.await??;
        assert!(stats.download_compressed_bytes > 0);
        rig.stop(peer).await
    })
    .await
    .context("SSE immediate delivery or half-close stalled")?
}

#[tokio::test]
async fn websocket_partial_frame_does_not_block_control_or_reverse_fin() -> Result<()> {
    timeout(LIMIT, async {
        let rig = Rig::start().await?;
        let peer = rig.connect(true).await?;
        let mut flow = rig.open(&peer, Mode::Delta).await?;
        flow.exchange(UPGRADE, SWITCH, &[]).await?;

        let text = frame(0x01, &b"a first fragmented event ".repeat(20));
        let (partial, rest) = text.split_at(128);
        download(&mut flow, partial)
            .await
            .context("partial WS frame withheld")?;
        // Both app data and its ping must cross before the incomplete reply
        // frame can finish, independently of downstream progress.
        let input = b"compare these synthetic entries ".repeat(32);
        upload(&mut flow, &masked(0x81, [1, 3, 5, 7], &input)).await?;
        upload(&mut flow, &masked(0x89, [1, 2, 3, 4], b"?")).await?;
        download(&mut flow, rest).await?;
        download(&mut flow, b"\x8a\x01?").await?;
        download(&mut flow, &frame(0x80, b"end of message")).await?;

        let close_code = 1000u16.to_be_bytes();
        download(&mut flow, &frame(0x88, &close_code)).await?;
        flow.backend.shutdown().await?;
        assert_eq!(flow.app.read(&mut [0]).await?, 0);
        upload(&mut flow, &masked(0x88, [5, 6, 7, 8], &close_code)).await?;
        flow.app.shutdown().await?;
        assert_eq!(flow.backend.read(&mut [0]).await?, 0);
        let stats = flow.pump.await??;
        assert!(stats.download_compressed_bytes > 0);
        rig.stop(peer).await
    })
    .await
    .context("WebSocket immediate delivery or half-close stalled")?
}

const EVENTS: usize = 48;
const GAPS_MS: [u64; 4] = [4, 8, 12, 4];

struct Reply {
    head: &'static [u8],
    events: Vec<Vec<u8>>,
    end: Vec<u8>,
}

fn reply(ws: bool) -> Reply {
    let mut rng = StdRng::seed_from_u64(312);
    let events = (0..EVENTS)
        .map(|i| {
            let token = [
                "tion", " compare", " result", " for", " the", " next", " value",
            ][i % 7];
            // Mix short token deltas with intermittent larger text fragments.
            let text = if i.is_multiple_of(11) {
                format!(
                    "{} {:016x}",
                    " compare the next input".repeat(13),
                    rng.next_u64()
                )
            } else {
                token.to_owned()
            };
            if ws {
                let event = format!(
                    r#"{{"type":"response.output_text.delta","index":{i},"delta":"{text}"}}"#
                );
                frame(0x81, event.as_bytes())
            } else {
                let event =
                    format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n");
                chunk(event.as_bytes())
            }
        })
        .collect();
    let (head, end): (&[u8], _) = if ws {
        (&[], frame(0x81, br#"{"type":"response.completed"}"#))
    } else {
        let mut end = chunk(b"data: [DONE]\n\n");
        end.extend_from_slice(SSE_END);
        (SSE_HEAD, end)
    };
    Reply { head, events, end }
}

struct Pace {
    request: Instant,
    emitted: Vec<Instant>,
    received: Vec<Instant>,
    complete: Instant,
}

impl Pace {
    fn report(&self, phase: &str) -> Value {
        let mut gaps = self
            .received
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .collect::<Vec<_>>();
        let mut emitted_gaps = self
            .emitted
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .collect::<Vec<_>>();
        let mut transit = self
            .received
            .iter()
            .zip(&self.emitted)
            .map(|(&arrival, &send)| arrival - send)
            .collect::<Vec<_>>();
        json!({
            "phase": phase,
            "event_count": self.received.len(),
            "ttft_us": (self.received[0] - self.request).as_micros(),
            "end_to_end_us": (self.complete - self.request).as_micros(),
            "inter_event_us_p50_p95_p99": percentiles(&mut gaps),
            "producer_gap_us_p50_p95_p99": percentiles(&mut emitted_gaps),
            "event_transit_us_p50_p95_p99": percentiles(&mut transit),
        })
    }
}

async fn paced(flow: &mut Flow, bytes: &[u8], reply: &Reply) -> Result<Pace> {
    let request = Instant::now();
    upload(flow, bytes).await?;
    let Flow { app, backend, .. } = flow;
    let produce = async {
        backend.write_all(reply.head).await?;
        let mut due = Deadline::now();
        let mut emitted = Vec::with_capacity(reply.events.len());
        for (i, event) in reply.events.iter().enumerate() {
            if i != 0 {
                sleep_until(due).await;
            }
            emitted.push(Instant::now());
            backend.write_all(event).await?;
            due += Duration::from_millis(GAPS_MS[i % GAPS_MS.len()]);
        }
        backend.write_all(&reply.end).await?;
        Ok::<_, anyhow::Error>(emitted)
    };
    let consume = async {
        expect(app, reply.head).await?;
        let mut buffer = vec![0; reply.events.iter().map(Vec::len).max().unwrap()];
        let mut received = Vec::with_capacity(reply.events.len());
        for event in &reply.events {
            let buf = &mut buffer[..event.len()];
            app.read_exact(buf).await?;
            received.push(Instant::now());
            ensure!(&*buf == event.as_slice(), "paced event mismatch");
        }
        expect(app, &reply.end).await?;
        Ok::<_, anyhow::Error>((received, Instant::now()))
    };
    // Only the correctness tests gate one event on receipt of the previous one.
    // Here the provider's clock is independent of the app's read progress.
    let (emitted, (received, complete)) = tokio::try_join!(produce, consume)?;
    Ok(Pace {
        request,
        emitted,
        received,
        complete,
    })
}

struct Corpus {
    sse: Reply,
    ws: Reply,
    cold_request: String,
    warm_request: String,
    ws_request: Vec<u8>,
    bulk_head: String,
    bulk_body: Vec<u8>,
}

impl Corpus {
    fn new() -> Self {
        let prefix = messages(192);
        let mut bulk_body = vec![0; 4 * 1024 * 1024];
        StdRng::seed_from_u64(981).fill_bytes(&mut bulk_body);
        let bulk_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            bulk_body.len(),
        );
        Self {
            sse: reply(false),
            ws: reply(true),
            cold_request: request(&prefix, 1, CALLER, SESSION),
            warm_request: request(&prefix, 2, CALLER, SESSION),
            ws_request: masked(
                0x81,
                [1, 3, 5, 7],
                br#"{"type":"response.create","input":"compare these runs"}"#,
            ),
            bulk_head,
            bulk_body,
        }
    }
}

fn payload(mode: Mode, stats: Stats) -> Value {
    json!({
        "upload_bytes": stats.upstream_bytes,
        "upload_framed_bytes": stats.framed_bytes,
        "download_bytes": stats.downstream_bytes,
        "download_framed_bytes": if matches!(mode, Mode::Raw) { stats.downstream_bytes } else { stats.download_framed_bytes },
        "download_compressed_logical_bytes": stats.download_compressed_bytes,
        "download_records": stats.download_records,
        "upload_independent": stats.independent,
        "upload_deltas": stats.deltas,
    })
}

async fn primary_only(
    mut flow: Flow,
    mode: Mode,
    corpus: &Corpus,
    cold_start: Instant,
) -> Result<Value> {
    let cold = paced(&mut flow, corpus.cold_request.as_bytes(), &corpus.sse).await?;
    let warm = paced(&mut flow, corpus.warm_request.as_bytes(), &corpus.sse).await?;
    let closing = Instant::now();
    let stats = flow.finish().await?;
    let half_close = closing.elapsed();
    Ok(json!({
        "cold_start_to_first_event_us": (cold.received[0] - cold_start).as_micros(),
        "turns": [cold.report("cold_identity_sse"), warm.report("warm_identity_sse")],
        "half_close_us": half_close.as_micros(),
        "primary": payload(mode, stats),
    }))
}

async fn concurrent(mut flow: Flow, mut ws: Flow, mode: Mode, corpus: &Corpus) -> Result<Value> {
    let http = async {
        let pace = paced(&mut flow, UNKEYED, &corpus.sse).await?;
        let gzip = flow.exchange(UNKEYED, GZIP_SSE, &[]).await?;
        let health = flow.exchange(HEALTH, OK, &[]).await?;
        Ok::<_, anyhow::Error>((pace, gzip, health))
    };
    let websocket = async {
        let started = Instant::now();
        ws.exchange(UPGRADE, SWITCH, &[]).await?;
        let upgrade = started.elapsed();
        let pace = paced(&mut ws, &corpus.ws_request, &corpus.ws).await?;
        Ok::<_, anyhow::Error>((pace, upgrade))
    };
    let ((sse, gzip, health), (text, upgrade)) = tokio::try_join!(http, websocket)?;
    let closing = Instant::now();
    let (http_stats, ws_stats) = tokio::try_join!(flow.finish(), ws.finish())?;
    let half_close = closing.elapsed();
    Ok(json!({
        "turns": [sse.report("unkeyed_identity_sse"), text.report("plain_websocket")],
        "encoded_sse_ttfb_us": gzip.as_micros(),
        "health_ttfb_us": health.as_micros(),
        "websocket_upgrade_us": upgrade.as_micros(),
        "half_close_us": half_close.as_micros(),
        "primary": payload(mode, http_stats),
        "sibling": payload(mode, ws_stats),
    }))
}

async fn bulk_opaque(mut flow: Flow, mode: Mode, corpus: &Corpus) -> Result<Value> {
    let request = Instant::now();
    upload(&mut flow, HEALTH).await?;
    let Flow { app, backend, .. } = &mut flow;
    let body = &corpus.bulk_body;
    let head = corpus.bulk_head.as_bytes();
    let start = Instant::now();
    let produce = async {
        backend.write_all(head).await?;
        backend.write_all(body).await?;
        Ok::<_, anyhow::Error>(())
    };
    let consume = async {
        expect(app, head).await?;
        ensure!(app.read_u8().await? == body[0], "incorrect first bulk byte");
        let first = Instant::now();
        let mut buffer = [0; 8192];
        for part in body[1..].chunks(buffer.len()) {
            app.read_exact(&mut buffer[..part.len()]).await?;
            ensure!(&buffer[..part.len()] == part, "bulk response mismatch");
        }
        Ok::<_, anyhow::Error>((first, Instant::now()))
    };
    let ((), (first, end)) = tokio::try_join!(produce, consume)?;
    let transfer_us = (end - start).as_micros();
    let closing = Instant::now();
    let stats = flow.finish().await?;
    Ok(json!({
        "first_body_byte_us": (first - request).as_micros(),
        "end_to_end_us": (end - request).as_micros(),
        "transfer_us": transfer_us,
        "body_bytes_per_second": body.len() as u128 * 1_000_000 / transfer_us.max(1),
        "half_close_us": closing.elapsed().as_micros(),
        "primary": payload(mode, stats),
    }))
}

#[derive(Clone, Copy)]
enum Phase {
    Primary,
    Concurrent,
    BulkOpaque,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary_only_paced",
            Self::Concurrent => "concurrent_mixed_paced",
            Self::BulkOpaque => "bulk_opaque_control",
        }
    }
}

fn udp(peer: &Peer) -> [u64; 4] {
    let stats = peer.connection.stats();
    [
        stats.udp_tx.bytes,
        stats.udp_rx.bytes,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
    ]
}

async fn open_profile(rig: &Rig, peer: &Peer, mode: Mode) -> Result<Flow> {
    let flow = rig.open(peer, mode).await?;
    // Pacing comes from the producer, not Nagle on the synthetic TCP peers.
    flow.backend.set_nodelay(true)?;
    flow.app.set_nodelay(true)?;
    Ok(flow)
}

async fn profile_phase(mode: Mode, version: &str, phase: Phase, corpus: &Corpus) -> Result<()> {
    let cold_start = Instant::now();
    let rig = Rig::start().await?;
    let bound = Instant::now();
    let peer = rig.connect(true).await?;
    let authorized = Instant::now();
    // The client counters include any ACK/control traffic observed in this
    // window, from just before opening the primary stream until its FIN drains
    // (and the sibling FIN in the concurrent phase).
    let [tx_bytes, rx_bytes, tx_datagrams, rx_datagrams] = udp(&peer);
    let opening = Instant::now();
    let flow = open_profile(&rig, &peer, mode).await?;
    let opened = Instant::now();
    let workload = match phase {
        Phase::Primary => primary_only(flow, mode, corpus, cold_start).await?,
        Phase::Concurrent => {
            let sibling = open_profile(&rig, &peer, mode).await?;
            concurrent(flow, sibling, mode, corpus).await?
        }
        Phase::BulkOpaque => bulk_opaque(flow, mode, corpus).await?,
    };
    let [
        total_sent_bytes,
        total_received_bytes,
        total_sent_datagrams,
        total_received_datagrams,
    ] = udp(&peer);
    println!(
        "{}",
        json!({
            "profile": "authenticated_loopback_quic",
            "version": version,
            "phase": phase.name(),
            "target_event_gap_pattern_ms": (!matches!(phase, Phase::BulkOpaque)).then_some(GAPS_MS),
            "setup": {
                "endpoint_agent_bind_us": (bound - cold_start).as_micros(),
                "quic_ticket_discovery_us": (authorized - bound).as_micros(),
                "primary_forward_open_us": (opened - opening).as_micros(),
            },
            "client_udp_open_through_fin": {
                "tx_bytes": total_sent_bytes - tx_bytes,
                "rx_bytes": total_received_bytes - rx_bytes,
                "tx_datagrams": total_sent_datagrams - tx_datagrams,
                "rx_datagrams": total_received_datagrams - rx_datagrams,
            },
            "workload": workload,
        })
    );
    rig.stop(peer).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "paced loopback profile: set PORTL_STREAM_BENCH=1"]
async fn paced_profile() -> Result<()> {
    ensure!(
        std::env::var("PORTL_STREAM_BENCH").is_ok_and(|value| value == "1"),
        "set PORTL_STREAM_BENCH=1"
    );
    let corpus = Corpus::new();
    for (version, mode) in [("raw", Mode::Raw), ("v2", Mode::V2), ("v3", Mode::Delta)] {
        for phase in [Phase::Primary, Phase::Concurrent, Phase::BulkOpaque] {
            timeout(LIMIT, profile_phase(mode, version, phase, &corpus))
                .await
                .with_context(|| format!("{version} {} profile stalled", phase.name()))??;
        }
    }
    Ok(())
}
