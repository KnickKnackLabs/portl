//! `PORTL_DELTA_REPLAY=1 cargo test -p portl-core --lib --release delta::replay::synthetic_uploads -- --exact --nocapture`
//! For process CPU (user + sys seconds) and peak RSS (bytes on macOS), run
//! `PORTL_DELTA_REPLAY=1 /usr/bin/time -l <lib-test-executable> --exact delta::replay::synthetic_uploads --nocapture`.
//! This includes the fixtures, test runtime and all comparisons, but not Cargo/rustc.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::future::try_join_all;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};

use super::history::Exchange;
use super::{History, Version, codec, record, upload};

const UPGRADE: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
// Empty, masked client ping. Like the upgrade, this is a separate R record.
const PING: &[u8] = &[0x89, 0x80, 0x11, 0x22, 0x33, 0x44];
const EMPTY_REPLY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n";
const END_BYTES: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    HttpFull,
    HttpFullSse,
    HttpRewrite,
    WsFull,
    WsIncremental,
}

impl Case {
    fn http(self) -> bool {
        matches!(self, Self::HttpFull | Self::HttpFullSse | Self::HttpRewrite)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tracked,
    Independent,
    Plain,
    Ws { prefix: usize },
}

struct Turn {
    kind: Kind,
    wire: Bytes,
    body: Bytes,
    reply: Bytes,
}

// Generated ASCII only. Different identifiers per turn/session, including the
// assistant's output that the next full-history request actually quotes.
fn code(mut state: u32, lines: usize) -> String {
    let mut text = String::with_capacity(lines * 40);
    for i in 0..lines {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        write!(text, "let local_{i} = table[0x{state:08x}];\\n").unwrap();
    }
    text
}

fn masked(body: &[u8], key: u32, prefix: &[u8]) -> Result<Bytes> {
    let mut wire = Vec::with_capacity(prefix.len() + 14 + body.len());
    wire.extend_from_slice(prefix);
    let start = wire.len();
    wire.push(0x81);
    if let Ok(len) = u16::try_from(body.len()) {
        // Even an incremental synthetic tool input exceeds 125 bytes.
        assert!(len > 125);
        wire.push(0xfe);
        wire.extend_from_slice(&len.to_be_bytes());
    } else {
        wire.push(0xff);
        wire.extend_from_slice(&u64::try_from(body.len())?.to_be_bytes());
    }
    wire.extend_from_slice(&key.to_be_bytes());
    let end = wire.len();
    wire.extend_from_slice(body);
    let (head, payload) = wire.split_at_mut(end);
    upload::mask(&head[start..], payload)?;
    Ok(wire.into())
}

fn json_reply(body: &str) -> Bytes {
    Bytes::from(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ))
}

fn sse_reply(mut text: &str) -> Result<Bytes> {
    const START: &str = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"";
    const END: &str = "\"}\n\n";
    let mut reply = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    while !text.is_empty() {
        // ASCII from code(): keep the only JSON escape (backslash-n) intact.
        let mut n = text.len().min(1 + usize::from(text.as_bytes()[0] % 4));
        if text.as_bytes()[n - 1] == b'\\' {
            n += 1;
        }
        let (token, rest) = text.split_at(n);
        let size = START.len() + token.len() + END.len();
        write!(reply, "{size:x}\r\n{START}{token}{END}\r\n")?;
        text = rest;
    }
    reply.push_str("e\r\ndata: [DONE]\n\n\r\n0\r\n\r\n");
    Ok(reply.into())
}

fn post(lane: u32, body: Bytes, kind: Kind, reply: Bytes) -> Turn {
    let mut wire = String::from(
        "POST /v1/responses HTTP/1.1\r\nHost: example.invalid\r\nAuthorization: Bearer synthetic-replay-only\r\n",
    );
    if kind != Kind::Independent {
        write!(wire, "X-Session-Id: synthetic-{lane}\r\n").unwrap();
    }
    write!(
        wire,
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(&body);
    Turn {
        kind,
        wire: wire.into(),
        body,
        reply,
    }
}

fn conversation(case: Case, lane: u32, turns: u32) -> Result<Vec<Turn>> {
    let mut history = String::new();
    let mut messages = Vec::with_capacity(turns as usize);
    for i in 0..turns {
        let seed = (lane << 16) + i * 3;
        // Interleave other traffic on this socket without adding it to the
        // conversation. Each interruption has a tracked turn on both sides.
        if case.http() && (i == turns / 3 || i == 2 * turns / 3) {
            let first = i == turns / 3;
            let reply = json_reply(r#"{"ok":true}"#);
            messages.push(if case == Case::HttpRewrite {
                // Both P paths: skip the codec, then attempt and roll back.
                let body = if first {
                    Bytes::from_static(br#"{"input":[]}"#)
                } else {
                    Bytes::from_static(
                        br#"{"input":"pL79Vt6Ju3+gnUKjlwRdX0/4e2h5s8oW9xiFAV3bdz7aPEcBQYHNS1Mr"}"#,
                    )
                };
                post(lane, body, Kind::Plain, reply)
            } else if first {
                Turn {
                    kind: Kind::Plain,
                    wire: Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"),
                    body: Bytes::new(),
                    reply,
                }
            } else {
                // No session identity: compress independently, but still
                // observe the complete response before resuming the session.
                let body = Bytes::from(format!(r#"{{"input":"{}"}}"#, code(seed, 24)));
                post(lane, body, Kind::Independent, reply)
            });
            continue;
        }
        let incremental = case == Case::WsIncremental && i != 0;
        let mut fields = String::new();
        if !case.http() {
            fields.push_str(r#""type":"response.create","#);
        }
        if incremental {
            history.clear();
            write!(fields, r#""previous_response_id":"resp_{}","#, i - 1)?;
        }
        if case == Case::HttpRewrite {
            // Break the long prefix every turn, then replace the context itself.
            write!(fields, r#""metadata":{{"revision":"{i}"}},"#)?;
            if i == turns / 2 {
                history.clear();
            }
        }
        let lines = if history.is_empty() && !incremental {
            2100
        } else {
            24
        };
        write!(
            history,
            r#"{{"role":"user","content":"{}"}}"#,
            code(seed, lines)
        )?;
        let stream = !case.http() || case == Case::HttpFullSse;
        let body = Bytes::from(format!(
            r#"{{{fields}"model":"synthetic","input":[{history}],"stream":{stream}}}"#
        ));
        let text = code(seed + 1, 96);
        let answer = format!(r#"{{"role":"assistant","content":"{text}"}}"#);
        write!(history, ",{answer},")?;
        messages.push(if case.http() {
            let reply = if stream {
                sse_reply(&text)?
            } else {
                json_reply(&format!(r#"{{"output":[{answer}]}}"#))
            };
            post(lane, body, Kind::Tracked, reply)
        } else {
            let prefix = if i == 0 {
                UPGRADE
            } else if i == turns / 2 {
                PING
            } else {
                &[]
            };
            Turn {
                kind: Kind::Ws {
                    prefix: prefix.len(),
                },
                wire: masked(&body, seed.wrapping_mul(2_654_435_761), prefix)?,
                body,
                reply: Bytes::new(),
            }
        });
    }
    Ok(messages)
}

#[derive(Clone, Copy)]
struct Sample {
    first: bool,
    raw: usize,
    sent: usize,
    local: Option<Duration>,
}

// Keep the rolling stream entirely within one conversation. Flush (not finish)
// after each message: the receiver must be able to dispatch it immediately.
fn zstd_comparison(messages: &[Turn], rolling: bool) -> Result<Vec<Sample>> {
    let mut stream = if rolling {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
        enc.include_checksum(true)?;
        Some((enc, zstd::stream::write::Decoder::new(Vec::new())?))
    } else {
        None
    };
    let mut samples = Vec::with_capacity(messages.len());
    for (index, msg) in messages.iter().enumerate() {
        let last = index + 1 == messages.len();
        let end = usize::from(last) * END_BYTES;
        let raw = msg.wire.len();
        if msg.body.len() <= record::COMPRESSED_OVERHEAD {
            // GET and tiny POST bypass both comparison codecs. All fixtures
            // finish on an eligible message, so the rolling stream is closed.
            ensure!(!last && msg.kind == Kind::Plain, "unexpected short turn");
            samples.push(Sample {
                first: index == 0,
                raw,
                sent: raw + record::PLAIN_OVERHEAD,
                local: None,
            });
            continue;
        }
        let start = Instant::now();
        let payload = if let Some((enc, dec)) = &mut stream {
            enc.write_all(&msg.body)?;
            if last {
                enc.do_finish()?;
            } else {
                enc.flush()?;
            }
            let compressed = enc.get_mut();
            let len = compressed.len();
            dec.write_all(compressed)?;
            dec.flush()?;
            ensure!(
                dec.get_ref().as_slice() == msg.body.as_ref(),
                "rolling reconstruction"
            );
            compressed.clear();
            dec.get_mut().clear();
            len
        } else {
            let frame = codec::encode(&msg.body, None)?;
            ensure!(
                codec::decode(&frame, None)? == msg.body,
                "independent reconstruction"
            );
            frame.payload.len()
        };
        let local = start.elapsed();
        // raw includes all original heads, masks, upgrades and control frames.
        let prefix = match msg.kind {
            Kind::Ws { prefix } => prefix,
            _ => 0,
        };
        let control = usize::from(prefix != 0) * record::RAW_OVERHEAD;
        let compressed = record::COMPRESSED_OVERHEAD + payload;
        let sent = if !rolling && compressed >= msg.body.len() {
            if matches!(msg.kind, Kind::Ws { .. }) {
                raw + control + (raw - prefix).div_ceil(64 * 1024) * record::RAW_OVERHEAD
            } else {
                raw + record::PLAIN_OVERHEAD
            }
        } else {
            // The stream cannot discard an expansion without losing its state.
            raw - msg.body.len() + compressed + control
        } + end;
        samples.push(Sample {
            first: index == 0,
            raw,
            sent,
            local: Some(local),
        });
    }
    Ok(samples)
}

// Read the actual writer position at each dispatch boundary, without a proxy
// task or assuming record boundaries coincide with transport writes.
struct Meter<'a> {
    pipe: DuplexStream,
    sent: &'a Cell<usize>,
}

impl AsyncWrite for Meter<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.pipe).poll_write(cx, buf))?;
        self.sent.set(self.sent.get() + n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Copy,
    Delta,
    WithReply,
}

async fn transfer(
    messages: &[Turn],
    path: Path,
    client: Exchange,
    agent: Exchange,
) -> Result<Vec<Sample>> {
    let (mut input, mut source) = duplex(64 * 1024);
    let (pipe, mut wire) = duplex(64 * 1024);
    let (mut sink, mut output) = duplex(64 * 1024);
    let sent = Cell::new(0);
    let mut meter = Meter { pipe, sent: &sent };
    let encode = async {
        let stats = if path == Path::Copy {
            tokio::io::copy(&mut source, &mut meter).await?;
            None
        } else {
            Some(record::encode(&mut source, &mut meter, &client).await?)
        };
        meter.shutdown().await?;
        anyhow::Ok(stats)
    };
    let decode = async {
        if path == Path::Copy {
            tokio::io::copy(&mut wire, &mut sink).await?;
        } else {
            record::decode(&mut wire, &mut sink, &agent).await?;
        }
        sink.shutdown().await?;
        anyhow::Ok(())
    };
    let drive = async {
        let mut samples = Vec::with_capacity(messages.len());
        let mut received = Vec::new();
        for (index, msg) in messages.iter().enumerate() {
            let raw = msg.wire.len();
            received.resize(raw, 0);
            let before = sent.get();
            let start = Instant::now();
            tokio::try_join!(input.write_all(&msg.wire), output.read_exact(&mut received))?;
            let local = start.elapsed();
            ensure!(
                received.as_slice() == msg.wire.as_ref(),
                "upload reconstruction"
            );
            let framed = sent.get() - before;
            if path != Path::Copy && msg.kind == Kind::Plain {
                ensure!(framed == raw + record::PLAIN_OVERHEAD, "plain record size");
            }
            samples.push(Sample {
                first: index == 0,
                raw,
                sent: framed,
                local: Some(local),
            });
            if path != Path::Copy && !msg.reply.is_empty() {
                let reply = if path == Path::Delta && msg.kind == Kind::Tracked {
                    EMPTY_REPLY
                } else {
                    msg.reply.as_ref()
                };
                // The downstream reader can lag the agent. Do not assume the
                // observers see matching read sizes or chunk boundaries.
                for part in reply.chunks(8192) {
                    agent.observe(part);
                }
                tokio::task::yield_now().await;
                for part in reply.chunks(37) {
                    client.observe(part);
                }
            }
        }
        let end = sent.get();
        input.shutdown().await?;
        ensure!(output.read(&mut [0]).await? == 0, "extra dispatch");
        let eof = sent.get() - end;
        ensure!(
            eof == usize::from(path != Path::Copy) * END_BYTES,
            "END size"
        );
        samples.last_mut().unwrap().sent += eof;
        anyhow::Ok(samples)
    };
    let (stats, (), samples) = tokio::try_join!(encode, decode, drive)?;
    if let Some(stats) = stats {
        assert_eq!(stats.framed_bytes, u64::try_from(sent.get())?);
        let count = |kind| messages.iter().filter(|m| m.kind == kind).count() as u64;
        let independent = 1 + count(Kind::Independent);
        let warm = messages.len() as u64 - independent - count(Kind::Plain);
        ensure!(stats.independent == independent, "unexpected cold upload");
        ensure!(stats.deltas == warm, "lost warm history after interruption");
    } else {
        ensure!(samples.iter().all(|s| s.sent == s.raw), "copy byte count");
    }
    Ok(samples)
}

async fn concurrent(sessions: &[Vec<Turn>], path: Path) -> Result<Vec<Sample>> {
    let client = History::default();
    let agent = History::default();
    let runs = try_join_all(sessions.iter().map(|messages| {
        transfer(
            messages,
            path,
            Exchange::new(client.clone(), "example.invalid", 8317, Version::V2),
            Exchange::new(agent.clone(), "example.invalid", 8317, Version::V2),
        )
    }))
    .await?;
    Ok(runs.into_iter().flatten().collect())
}

fn report(case: &str, mode: &str, samples: &[Sample]) {
    let modeled = mode.starts_with("zstd-");
    let bytes = if modeled { "modeled_sent_B" } else { "sent_B" };
    let clock = if modeled {
        "serial_codec_wall_ns"
    } else {
        "duplex_dispatch_wall_ns"
    };
    for (phase, first) in [("cold", Some(true)), ("warm", Some(false)), ("all", None)] {
        let mut elapsed = Vec::new();
        let mut raw = 0;
        let mut sent = 0;
        let mut n = 0;
        for s in samples
            .iter()
            .filter(|s| first.is_none_or(|cold| cold == s.first))
        {
            n += 1;
            if let Some(local) = s.local {
                elapsed.push(local.as_nanos());
            }
            raw += s.raw;
            sent += s.sent;
        }
        elapsed.sort_unstable();
        let timed = elapsed.len();
        let q = |percent: usize| elapsed[(timed * percent).div_ceil(100) - 1];
        println!(
            "{case} {mode} {phase} n={n} raw_B={raw} {bytes}={sent} timed_n={timed} {clock}_p50/p95/p99={}/{}/{} sim_serial_us_direct/relay={}/{sent}",
            q(50),
            q(95),
            q(99),
            sent.div_ceil(5)
        );
    }
}

#[tokio::test]
async fn synthetic_uploads() -> Result<()> {
    let measure = std::env::var_os("PORTL_DELTA_REPLAY").is_some();
    let (lanes, turns) = if measure { (4, 20) } else { (2, 6) };
    let mut totals = BTreeMap::<_, Vec<Sample>>::new();
    if measure {
        println!(
            "Synthetic upload only; {lanes} concurrent sessions, {turns} turns each; first=cold, later=warm including rewrites and misses. No QUIC or live path."
        );
        println!(
            "Copy and delta: measured duplex upload dispatch wall time, including contention, excluding own replies. Zstd: modeled record bytes, serial body codec roundtrip wall time only (untimed bypasses); not comparable to dispatch or CPU time."
        );
        println!(
            "Delta uses empty tracked replies; delta-http-tail observes JSON or chunked token SSE (HttpFullSse). WS includes upgrade and masked ping, never uses replies. Framed bytes include END, exclude setup."
        );
        println!(
            "Simulation only: serialized upload totals at direct 40 Mbit/s or relay 8 Mbit/s; add one-way propagation per turn separately: direct 10 ms or relay 45 ms. No queuing/loss model."
        );
    }
    for case in [
        Case::HttpFull,
        Case::HttpFullSse,
        Case::HttpRewrite,
        Case::WsFull,
        Case::WsIncremental,
    ] {
        let sessions = (1..=lanes)
            .map(|lane| conversation(case, lane, turns))
            .collect::<Result<Vec<_>>>()?;
        let copy = concurrent(&sessions, Path::Copy).await?;
        let compare = |rolling| -> Result<Vec<Sample>> {
            let mut samples = Vec::new();
            for session in &sessions {
                samples.extend(zstd_comparison(session, rolling)?);
            }
            Ok(samples)
        };
        let independent = compare(false)?;
        let rolling = compare(true)?;
        let delta = concurrent(&sessions, Path::Delta).await?;
        let with_reply = if case.http() {
            Some(concurrent(&sessions, Path::WithReply).await?)
        } else {
            None
        };
        if measure {
            for (mode, samples) in [
                ("copy", &copy),
                ("zstd-message", &independent),
                ("zstd-rolling", &rolling),
                ("delta", &delta),
                ("delta-http-tail", with_reply.as_ref().unwrap_or(&delta)),
            ] {
                report(&format!("{case:?}"), mode, samples);
                totals.entry(mode).or_default().extend_from_slice(samples);
            }
        }
    }
    for (mode, samples) in totals {
        report("All", mode, &samples);
    }
    Ok(())
}
