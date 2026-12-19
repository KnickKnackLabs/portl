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
use super::{History, codec, record, upload};

const UPGRADE: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    HttpFull,
    HttpRewrite,
    WsFull,
    WsIncremental,
}

impl Case {
    fn http(self) -> bool {
        matches!(self, Self::HttpFull | Self::HttpRewrite)
    }
}

struct Turn {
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

fn masked(body: &[u8], key: u32, first: bool) -> Result<Bytes> {
    let mut wire = Vec::with_capacity(UPGRADE.len() + 14 + body.len());
    if first {
        wire.extend_from_slice(UPGRADE);
    }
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

fn conversation(case: Case, lane: u32, turns: u32) -> Result<Vec<Turn>> {
    let mut history = String::new();
    let mut messages = Vec::new();
    for i in 0..turns {
        let seed = (lane << 16) + i * 3;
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
        let body = if case == Case::HttpRewrite && i + 1 == turns {
            // A real raw fallback; do not drop it from the warm or total rows.
            Bytes::from_static(br#"{"input":[]}"#)
        } else {
            Bytes::from(format!(
                r#"{{{fields}"model":"synthetic","input":[{history}],"stream":true}}"#
            ))
        };
        let wire = if case.http() {
            let mut bytes = format!(
                "POST /v1/responses HTTP/1.1\r\nHost: example.invalid\r\nAuthorization: Bearer synthetic-replay-only\r\nX-Session-Id: synthetic-{lane}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ).into_bytes();
            bytes.extend_from_slice(&body);
            Bytes::from(bytes)
        } else {
            masked(&body, seed.wrapping_mul(2_654_435_761), i == 0)?
        };
        let answer = format!(
            r#"{{"role":"assistant","content":"{}"}}"#,
            code(seed + 1, 96)
        );
        write!(history, ",{answer},")?;
        let reply = if case.http() {
            Bytes::from(format!(r#"{{"output":[{answer}]}}"#))
        } else {
            Bytes::new()
        };
        messages.push(Turn { wire, body, reply });
    }
    Ok(messages)
}

#[derive(Clone, Copy)]
struct Sample {
    first: bool,
    raw: usize,
    sent: usize,
    local: Duration,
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
        // Same envelope for both comparison codecs. Count the raw upgrade,
        // original HTTP/WS headers (including masks), and one EOF per stream.
        let raw = msg.wire.len();
        let upgrade =
            usize::from(index == 0 && msg.wire.starts_with(UPGRADE)) * record::RAW_OVERHEAD;
        let compressed = record::COMPRESSED_OVERHEAD + payload;
        let sent = if !rolling && compressed >= msg.body.len() {
            raw + raw.div_ceil(64 * 1024) * record::RAW_OVERHEAD
        } else {
            // The stream cannot discard an expansion without losing its state.
            raw - msg.body.len() + compressed + upgrade
        } + usize::from(last);
        samples.push(Sample {
            first: index == 0,
            raw,
            sent,
            local,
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
            samples.push(Sample {
                first: index == 0,
                raw,
                sent: sent.get() - before,
                local,
            });
            if path != Path::Copy && !msg.reply.is_empty() {
                let body = if path == Path::WithReply {
                    msg.reply.as_ref()
                } else {
                    &[]
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                for exchange in [&agent, &client] {
                    exchange.observe(head.as_bytes());
                    if !body.is_empty() {
                        exchange.observe(body);
                    }
                }
            }
        }
        let end = sent.get();
        input.shutdown().await?;
        ensure!(output.read(&mut [0]).await? == 0, "extra dispatch");
        samples.last_mut().unwrap().sent += sent.get() - end;
        anyhow::Ok(samples)
    };
    let (stats, (), samples) = tokio::try_join!(encode, decode, drive)?;
    if let Some(stats) = stats {
        assert_eq!(stats.framed_bytes, u64::try_from(sent.get())?);
        ensure!(
            stats.independent > 0 && stats.deltas > 0,
            "missing cold or warm codec path"
        );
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
            Exchange::new(client.clone(), "example.invalid", 8317),
            Exchange::new(agent.clone(), "example.invalid", 8317),
        )
    }))
    .await?;
    Ok(runs.into_iter().flatten().collect())
}

fn report(case: &str, mode: &str, samples: &[Sample]) {
    for (phase, first) in [("cold", Some(true)), ("warm", Some(false)), ("all", None)] {
        let mut elapsed = Vec::new();
        let mut raw = 0;
        let mut sent = 0;
        for s in samples
            .iter()
            .filter(|s| first.is_none_or(|cold| cold == s.first))
        {
            elapsed.push(s.local.as_nanos());
            raw += s.raw;
            sent += s.sent;
        }
        elapsed.sort_unstable();
        let n = elapsed.len();
        let q = |percent: usize| elapsed[(n * percent).div_ceil(100) - 1];
        println!(
            "{case} {mode} {phase} n={n} raw_B={raw} sent_B={sent} local_ns_p50/p95/p99={}/{}/{} sim_serial_us_direct/relay={}/{sent}",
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
    let (lanes, turns) = if measure { (4, 20) } else { (2, 4) };
    let mut totals = BTreeMap::<_, Vec<Sample>>::new();
    if measure {
        println!(
            "Synthetic upload only; {lanes} concurrent sessions, {turns} turns each; first=cold, later=warm including rewrites and misses. No QUIC or live path."
        );
        println!(
            "Copy and delta: local duplex dispatch wall time (excludes replies); zstd: serial body codec roundtrip, modeled record bytes. Raw and ordered chunks have identical byte counts. WS never uses replies."
        );
        println!(
            "Simulation only: serialized upload totals at direct 40 Mbit/s or relay 8 Mbit/s; add one-way propagation per turn separately: direct 10 ms or relay 45 ms. No queuing/loss model."
        );
    }
    for case in [
        Case::HttpFull,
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
