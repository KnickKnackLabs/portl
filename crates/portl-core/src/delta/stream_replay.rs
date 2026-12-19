//! `PORTL_STREAM_REPLAY=1 cargo test -p portl-core --release --lib delta::stream_replay::profiles -- --ignored --exact --nocapture`
//!
//! Optional external fixture: set `PORTL_STREAM_TRACE` to a local synthetic kit
//! file and `PORTL_STREAM_KIND` to `sse`, `ws`, or `pmd`. Each file is one eligible
//! scope, with successive big-endian u16 lengths (1..=8192) and those exact read
//! bytes. EOF must land between records. Do not supply production traces.

use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::ops::Range;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compress, Compression, FlushCompress};
use serde_json::{Value, json};
use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective::{ZSTD_e_end, ZSTD_e_flush};
use zstd::zstd_safe::{self, CCtx, CParameter, DCtx, DParameter, InBuffer, OutBuffer};

use super::download::{Decoder, Encoder, LIMIT};
use super::history::Exchange;
use super::response::{Kind, Span};
use super::{History, Version};

const MAX_TRACE_READS: usize = 65_536;

fn max_payload() -> usize {
    zstd_safe::compress_bound(LIMIT) + 6
}

fn zstd_result(result: zstd_safe::SafeResult) -> Result<usize> {
    result.map_err(|code| anyhow::anyhow!("replay zstd: {}", zstd_safe::get_error_name(code)))
}

// A conventional finished zstd frame per eligible scope, with the same window
// and match table as v3. Flush every eligible read; no adaptive bypass, tiny
// literal optimization or mux framing. Unscoped bytes stay verbatim in totals.
struct Rolling {
    epoch: Option<(Kind, CCtx<'static>, DCtx<'static>)>,
    wire: Vec<u8>,
    decoded: Vec<u8>,
    bytes: usize,
    peak_context: [usize; 2],
}

impl Rolling {
    fn new() -> Self {
        Self {
            epoch: None,
            wire: vec![0; max_payload()],
            decoded: vec![0; LIMIT + 1],
            bytes: 0,
            peak_context: [0; 2],
        }
    }

    fn start(&mut self, kind: Kind) -> Result<()> {
        let mut encoder = CCtx::try_create().context("replay encoder unavailable")?;
        for setting in [
            CParameter::CompressionLevel(1),
            CParameter::WindowLog(15),
            CParameter::HashLog(15),
            CParameter::ChecksumFlag(false),
            CParameter::ContentSizeFlag(false),
            CParameter::DictIdFlag(false),
        ] {
            zstd_result(encoder.set_parameter(setting))?;
        }
        let mut decoder = DCtx::try_create().context("replay decoder unavailable")?;
        zstd_result(decoder.set_parameter(DParameter::WindowLogMax(15)))?;
        self.epoch = Some((kind, encoder, decoder));
        Ok(())
    }

    fn transfer(&mut self, plain: &[u8], finish: bool) -> Result<()> {
        let Some((_, encoder, decoder)) = &mut self.epoch else {
            return Ok(());
        };
        let mut input = InBuffer::around(plain);
        let mut output = OutBuffer::around(self.wire.as_mut_slice());
        let mode = if finish { ZSTD_e_end } else { ZSTD_e_flush };
        let remaining = zstd_result(encoder.compress_stream2(&mut output, &mut input, mode))?;
        ensure!(
            remaining == 0 && input.pos == plain.len(),
            "incomplete zstd flush"
        );
        let size = output.pos();
        let mut input = InBuffer::around(&self.wire[..size]);
        let mut output = OutBuffer::around(self.decoded.as_mut_slice());
        let next = zstd_result(decoder.decompress_stream(&mut output, &mut input))?;
        let used = output.pos();
        ensure!(
            input.pos == size && (next == 0) == finish && &self.decoded[..used] == plain,
            "streaming zstd round trip"
        );
        self.bytes += size;
        Ok(())
    }

    fn measure_context(&mut self) {
        if let Some((_, encoder, decoder)) = &self.epoch {
            update_peak(&mut self.peak_context, [encoder.sizeof(), decoder.sizeof()]);
        }
    }

    fn end(&mut self) -> Result<()> {
        self.transfer(&[], true)?;
        self.measure_context();
        self.epoch = None;
        Ok(())
    }

    fn push(&mut self, input: &[u8], kind: Kind, range: &Range<usize>) -> Result<()> {
        self.bytes += input.len() - range.len();
        if range.is_empty() {
            return self.end();
        }
        if range.start != 0
            || self
                .epoch
                .as_ref()
                .is_some_and(|(active, ..)| *active != kind)
        {
            self.end()?;
        }
        if self.epoch.is_none() {
            self.start(kind)?;
        }
        self.transfer(&input[range.clone()], false)?;
        if range.end < input.len() {
            self.end()?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Records {
    count: usize,
    compressed: usize,
    tiny: usize,
    largest_payload: usize,
}

fn cut<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (piece, tail) = bytes.split_at_checked(len).context("short replay record")?;
    *bytes = tail;
    Ok(piece)
}

fn word(bytes: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(cut(bytes, 2)?.try_into()?))
}

fn check_records(
    decoder: &mut Decoder,
    input: &[u8],
    mut wire: &[u8],
    scope: &Range<usize>,
    records: &mut Records,
) -> Result<()> {
    let mut original = input;
    while !wire.is_empty() {
        records.count += 1;
        let position = input.len() - original.len();
        let tag = word(&mut wire)?;
        let reconstructed = match tag {
            1..=0x2000 => {
                decoder.reset();
                cut(&mut wire, usize::from(tag))?
            }
            0x4001..=0x4010 => {
                let len = usize::from(tag & 0x3fff);
                ensure!(
                    scope.start <= position && position + len <= scope.end,
                    "unscoped literal"
                );
                records.tiny += len;
                cut(&mut wire, len)?
            }
            0x8001..=0xbfff => {
                let len = usize::from(tag & 0x3fff);
                let plain = usize::from(word(&mut wire)?);
                ensure!(
                    len <= max_payload() && (1..=LIMIT).contains(&plain),
                    "record bound"
                );
                ensure!(
                    scope.start <= position && position + plain <= scope.end,
                    "unscoped compression"
                );
                records.compressed += plain;
                records.largest_payload = records.largest_payload.max(len);
                decoder.unpack(cut(&mut wire, len)?, plain)?
            }
            _ => bail!("unexpected replay record"),
        };
        ensure!(
            reconstructed == cut(&mut original, reconstructed.len())?,
            "v3 round trip"
        );
    }
    ensure!(original.is_empty(), "v3 delayed input beyond its read");
    Ok(())
}

fn update_peak(peak: &mut [usize; 2], current: [usize; 2]) {
    for (high, value) in peak.iter_mut().zip(current) {
        *high = (*high).max(value);
    }
}

struct Profile {
    encoder: Encoder,
    decoder: Decoder,
    wire: Vec<u8>,
    v3_bytes: usize,
    v3_samples: Vec<u128>,
    v3_peak: [usize; 2],
    records: Records,
    zstd: Rolling,
    zstd_samples: Vec<u128>,
    raw: usize,
    eligible: usize,
    max_read: usize,
    max_push: usize,
}

impl Profile {
    fn new() -> Self {
        Self {
            encoder: Encoder::default(),
            decoder: Decoder::default(),
            wire: Vec::with_capacity(max_payload() + 8),
            v3_bytes: 2, // The download wrapper adds the END word at EOF.
            v3_samples: Vec::new(),
            v3_peak: [0; 2],
            records: Records::default(),
            zstd: Rolling::new(),
            zstd_samples: Vec::new(),
            raw: 0,
            eligible: 0,
            max_read: 0,
            max_push: 0,
        }
    }

    fn push(&mut self, input: &[u8], span: Span) -> Result<()> {
        ensure!((1..=LIMIT).contains(&input.len()), "replay read bound");
        let kind = span.kind;
        let range = if matches!(kind, Kind::Sse | Kind::Ws | Kind::Pmd) {
            span.range.clone()
        } else {
            0..0
        };
        ensure!(
            range.start <= range.end && range.end <= input.len(),
            "replay scope bound"
        );
        self.raw += input.len();
        self.eligible += range.len();
        self.max_read = self.max_read.max(input.len());

        self.wire.clear();
        let start = Instant::now();
        self.encoder.push(input, span, &mut self.wire)?;
        check_records(
            &mut self.decoder,
            input,
            &self.wire,
            &range,
            &mut self.records,
        )?;
        self.v3_samples.push(start.elapsed().as_nanos());
        self.v3_bytes += self.wire.len();
        self.max_push = self.max_push.max(self.wire.len());
        update_peak(
            &mut self.v3_peak,
            [self.encoder.context_bytes(), self.decoder.context_bytes()],
        );

        let start = Instant::now();
        self.zstd.push(input, kind, &range)?;
        self.zstd_samples.push(start.elapsed().as_nanos());
        self.zstd.measure_context();
        Ok(())
    }

    fn report(mut self, case: &str, shape: &str) -> Result<()> {
        ensure!(self.raw != 0, "empty replay fixture");
        self.zstd.end()?;
        println!(
            "{case} {shape} reads={} max_read_B={} read_cap_B={LIMIT} eligible_B={} unscoped_B={}",
            self.v3_samples.len(),
            self.max_read,
            self.eligible,
            self.raw - self.eligible
        );
        println!("  raw wire_B={}", self.raw);
        println!(
            "  v3 records={} compressed_input_B={} tiny_input_B={} eligible_plain_B={} max_push_B={} max_compressed_payload_B={} payload_cap_B={}",
            self.records.count,
            self.records.compressed,
            self.records.tiny,
            self.eligible - self.records.compressed,
            self.max_push,
            self.records.largest_payload,
            max_payload()
        );
        let [mut v3_samples, mut zstd_samples] = [self.v3_samples, self.zstd_samples];
        timing("v3", self.v3_bytes, self.v3_peak, &mut v3_samples);
        timing(
            "streaming-zstd",
            self.zstd.bytes,
            self.zstd.peak_context,
            &mut zstd_samples,
        );
        Ok(())
    }
}

fn timing(codec: &str, bytes: usize, [encoder, decoder]: [usize; 2], samples: &mut [u128]) {
    let first = samples[0];
    samples.sort_unstable();
    let q = |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1];
    println!(
        "  {codec} wire_B={bytes} encoder/decoder_context_B_peak={encoder}/{decoder} first_read_ns={first} read_roundtrip_check_ns_p50/p95/p99={}/{}/{}",
        q(50),
        q(95),
        q(99)
    );
}

#[derive(Default)]
struct Reads {
    data: Vec<u8>,
    ends: Vec<usize>,
}

impl Reads {
    fn push(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
        self.ends.push(self.data.len());
    }

    fn frame(&mut self, flags: u8, payload: &[u8]) -> Result<()> {
        self.data.push(flags);
        if payload.len() <= 125 {
            self.data.push(u8::try_from(payload.len())?);
        } else if let Ok(len) = u16::try_from(payload.len()) {
            self.data.push(126);
            self.data.extend_from_slice(&len.to_be_bytes());
        } else {
            self.data.push(127);
            self.data
                .extend_from_slice(&u64::try_from(payload.len())?.to_be_bytes());
        }
        self.push(payload);
        Ok(())
    }

    fn replay(&self, profile: &mut Profile, exchange: &Exchange, coalesced: bool) -> Result<()> {
        let mut start = 0;
        let end = self.data.len();
        let ends = if coalesced {
            std::slice::from_ref(&end)
        } else {
            &self.ends
        };
        for &end in ends {
            for read in self.data[start..end].chunks(LIMIT) {
                profile.push(read, exchange.observe(read))?;
            }
            start = end;
        }
        Ok(())
    }
}

fn envelopes() -> Vec<String> {
    const TOKENS: &[&str] = &[
        "fn ",
        "collect",
        "(items",
        ": &[Item]",
        ") {\n",
        "    for ",
        "item in items ",
        "{\n        ",
        "if item",
        ".is_ready()",
        " {\n",
        "            ",
        "emit(item",
        ".key());\n",
        "        }\n",
        "    }\n}\n",
    ];
    const ARGS: &[&str] = &[
        "{\"path\":",
        "\"src/lib.rs\"",
        ",\"start\":",
        "1",
        ",\"end\":",
        "120}",
    ];
    let snapshot = "    let entry = pending.get(id).filter(|item| item.is_ready());\n".repeat(180);
    (0..1024)
        .map(|n| {
            let (kind, delta) = match n % 32 {
                0 => ("response.output_item.snapshot", snapshot.as_str()),
                18..=23 => ("response.function_call_arguments.delta", ARGS[n % 32 - 18]),
                24 => ("response.output_item.done", ""),
                _ => ("response.output_text.delta", TOKENS[n % TOKENS.len()]),
            };
            json!({ "type": kind, "sequence_number": n, "item_id": "item_synthetic",
            "output_index": n / 32, "content_index": 0, "delta": delta })
            .to_string()
        })
        .collect()
}

fn sse(events: impl IntoIterator<Item = String>) -> Reads {
    let mut identity = Reads::default();
    identity.push(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n");
    for (i, event) in events.into_iter().enumerate() {
        if i % 37 == 0 {
            identity.push(b"3\r\n:\n\n\r\n");
        }
        let packet = format!("{:x}\r\n{event}\n\n\r\n", event.len() + 2);
        identity.push(packet.as_bytes());
    }
    identity.push(b"0\r\nX-Checksum: fixture-end\r\n\r\n");
    identity
}

const TEXT: &str = "The first train leaves Zürich at 06:48. Change at Basel for platform 12, \
    then follow the blue signs marked Sortie. 東京駅では東口を利用してください。 \
    Hãy giữ vé đến cuối hành trình. If the connection is cancelled, send the booking \
    reference and a screenshot of the departure board to the service desk.";

fn chat() -> Reads {
    let chunks = TEXT
        .split_inclusive(' ')
        .map(|word| (json!({"content": word}), None))
        .chain([(json!({}), Some("stop"))])
        .map(|(delta, finish)| {
            let chunk = json!({"id":"chatcmpl-fixture","object":"chat.completion.chunk",
                "model":"synthetic","choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
            format!("data: {chunk}")
        });
    sse(chunks.chain(["data: [DONE]".into()]))
}

fn anthropic() -> Reads {
    let mut events = Vec::new();
    let mut emit = |kind: &str, mut data: Value| {
        data["type"] = kind.into();
        events.push(format!("event: {kind}\ndata: {data}"));
    };
    emit(
        "message_start",
        json!({"message":{"id":"msg_fixture","type":"message",
        "role":"assistant","model":"synthetic","content":[]}}),
    );
    emit(
        "content_block_start",
        json!({"index":0,"content_block":{"type":"thinking","thinking":""}}),
    );
    for thought in [
        "Check local time",
        " across the border.",
        " Verify the revised timetable.",
    ] {
        emit(
            "content_block_delta",
            json!({"index":0,"delta":{"type":"thinking_delta","thinking":thought}}),
        );
    }
    let signature = STANDARD.encode(noise(1536));
    emit(
        "content_block_delta",
        json!({"index":0,"delta":{"type":"signature_delta","signature":signature}}),
    );
    emit("content_block_stop", json!({"index":0}));
    emit(
        "content_block_start",
        json!({"index":1,"content_block":{"type":"text","text":""}}),
    );
    for word in TEXT.split_inclusive(' ') {
        emit(
            "content_block_delta",
            json!({"index":1,"delta":{"type":"text_delta","text":word}}),
        );
    }
    emit("content_block_stop", json!({"index":1}));
    emit(
        "content_block_start",
        json!({"index":2,"content_block":{"type":"tool_use",
        "id":"toolu_fixture","name":"departures","input":{}}}),
    );
    for part in [r#"{"from":"Zür"#, r#"ich","to":"Basel","#, r#""hour":6}"#] {
        emit(
            "content_block_delta",
            json!({"index":2,"delta":{"type":"input_json_delta","partial_json":part}}),
        );
    }
    emit("content_block_stop", json!({"index":2}));
    emit(
        "message_delta",
        json!({"delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":128}}),
    );
    emit("message_stop", json!({}));
    sse(events)
}

fn http_fixtures(events: &[String]) -> Result<[Reads; 3]> {
    let identity = sse(events.iter().map(|event| format!("data: {event}")));
    let mut sample = String::new();
    for event in events.iter().take(64) {
        writeln!(sample, "data: {event}\n")?;
    }

    let payload = zstd::stream::encode_all(sample.as_bytes(), 1)?;
    let mut encoded = Reads::default();
    encoded.push(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    ).as_bytes());
    encoded.push(&payload);

    let mut plain = Reads::default();
    plain.push(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
    Ok([identity, encoded, plain])
}

const PMD: &str = "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n";

fn noise(len: usize) -> Vec<u8> {
    let mut payload = vec![0; len];
    let mut state = 0x1234_5678_90ab_cdef_u64;
    for bytes in payload.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.copy_from_slice(&state.to_be_bytes());
    }
    payload
}

fn ws_fixtures(events: &[String]) -> Result<[Reads; 3]> {
    const HEAD: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    let mut mixed = Reads::default();
    let mut pmd = Reads::default();
    let mut entropy = Reads::default();
    mixed.push(format!("{HEAD}\r\n").as_bytes());
    pmd.push(format!("{HEAD}{PMD}\r\n").as_bytes());
    entropy.push(&mixed.data);
    let mut deflate = Compress::new(Compression::default(), false);
    let mut wire = Vec::new();
    for (i, event) in events.iter().enumerate() {
        if i % 37 == 0 {
            for fixture in [&mut mixed, &mut pmd] {
                fixture.push(&[0x89, 0, 0x8a, 0]);
            }
        }
        mixed.frame(0x81, event.as_bytes())?;
        // RFC 7692: reset between messages, omit the sync-flush marker and set RSV1.
        deflate.reset();
        wire.clear();
        wire.reserve(event.len() + 64);
        deflate.compress_vec(event.as_bytes(), &mut wire, FlushCompress::Sync)?;
        ensure!(
            deflate.total_in() == u64::try_from(event.len())? && wire.len() < wire.capacity(),
            "short PMD flush"
        );
        let data = wire
            .strip_suffix(&[0, 0, 0xff, 0xff])
            .context("PMD flush marker")?;
        pmd.frame(0xc1, data)?;
    }
    mixed.push(&[0x88, 0]);
    pmd.push(&[0x88, 0]);

    let payload = noise(12 * LIMIT);
    let mut counts = [0.0_f64; 256];
    for &byte in &payload {
        counts[usize::from(byte)] += 1.0;
    }
    let n = counts.iter().sum::<f64>();
    let h: f64 = counts
        .into_iter()
        .filter(|&c| c > 0.0)
        .map(|c| -(c / n) * (c / n).log2())
        .sum();
    println!(
        "ws-entropy binary payload: empirical marginal entropy estimate={h:.5} bits/byte, {:.1} B (not a compression bound)",
        h * n / 8.0
    );
    entropy.frame(0x82, &payload)?;
    entropy.push(&[0x88, 0]);
    Ok([mixed, pmd, entropy])
}

fn builtin() -> Result<()> {
    const UPGRADE: &str = "GET /ws HTTP/1.1\r\nHost: example.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let events = envelopes();
    let [identity, encoded, plain] = http_fixtures(&events)?;
    let chat = chat();
    let anthropic = anthropic();
    let [mixed, pmd, entropy] = ws_fixtures(&events)?;
    for (shape, coalesced) in [("paced-shape", false), ("coalesced-8k", true)] {
        let exchange = || Exchange::new(History::default(), "example.invalid", 8317, Version::V3);
        for (case, replies) in [
            ("http-mixed", &[&identity, &encoded, &plain, &identity][..]),
            ("sse-chat", &[&chat][..]),
            ("sse-anthropic", &[&anthropic][..]),
        ] {
            let http = exchange();
            let mut profile = Profile::new();
            for reply in replies {
                http.plain(false);
                reply.replay(&mut profile, &http, coalesced)?;
            }
            ensure!(
                profile.records.compressed > 0,
                "HTTP fixture never compressed"
            );
            profile.report(case, shape)?;
        }
        for (case, fixture, extension) in [
            ("ws-mixed", &mixed, ""),
            ("ws-pmd", &pmd, PMD),
            ("ws-entropy", &entropy, ""),
        ] {
            let ws = exchange();
            ws.raw(format!("{UPGRADE}{extension}\r\n").as_bytes());
            let mut profile = Profile::new();
            fixture.replay(&mut profile, &ws, coalesced)?;
            ensure!(
                profile.eligible > 0 && ws.allows_masked() == (extension == PMD),
                "WS fixture negotiation"
            );
            profile.report(case, shape)?;
        }
    }
    Ok(())
}

fn trace_read(source: &mut impl Read, buf: &mut [u8; LIMIT]) -> Result<Option<usize>> {
    let mut prefix = [0; 2];
    match source.read_exact(&mut prefix[..1]) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("read replay trace"),
    }
    source
        .read_exact(&mut prefix[1..])
        .context("short trace prefix")?;
    let len = usize::from(u16::from_be_bytes(prefix));
    ensure!((1..=LIMIT).contains(&len), "trace read bound");
    source
        .read_exact(&mut buf[..len])
        .context("short trace read")?;
    Ok(Some(len))
}

fn external(path: &std::ffi::OsStr) -> Result<()> {
    let (label, kind) = match env::var("PORTL_STREAM_KIND").as_deref() {
        Ok("sse") => ("trace-sse", Kind::Sse),
        Ok("ws") => ("trace-ws", Kind::Ws),
        Ok("pmd") => ("trace-pmd-opaque", Kind::Pmd),
        _ => bail!("PORTL_STREAM_KIND must be sse, ws, or pmd"),
    };
    let metadata = fs::metadata(path).context("trace metadata unavailable")?;
    ensure!(metadata.is_file(), "trace must be a regular file");
    let mut source = BufReader::new(File::open(path).context("trace unavailable")?);
    let mut buf = [0; LIMIT];
    let mut profile = Profile::new();
    while let Some(len) = trace_read(&mut source, &mut buf)? {
        ensure!(
            profile.v3_samples.len() < MAX_TRACE_READS,
            "trace read count bound"
        );
        profile.push(
            &buf[..len],
            Span {
                kind,
                range: 0..len,
            },
        )?;
    }
    profile.report(label, "fixture-reads")
}

#[test]
#[ignore = "release replay profile"]
fn profiles() -> Result<()> {
    ensure!(
        env::var("PORTL_STREAM_REPLAY").as_deref() == Ok("1"),
        "set PORTL_STREAM_REPLAY=1"
    );
    println!(
        "Synthetic reply replay: read/flush wall time includes byte-exact decode checks, not parsing, fixture I/O, pacing delays, or a real transport. Raw bytes are an untimed reference; zstd includes frame ends but no mux framing. Context bytes are native zstd workspace only."
    );
    if let Some(path) = env::var_os("PORTL_STREAM_TRACE") {
        external(&path)
    } else {
        builtin()
    }
}

#[test]
fn trace_read_rejects_bad_lengths_and_truncation() -> Result<()> {
    let mut buf = [0; LIMIT];
    for mut bad in [&[0][..], &[0, 0], &[0, 2, 1], &[0x20, 0x01]] {
        assert!(trace_read(&mut bad, &mut buf).is_err());
    }
    let mut packet = u16::try_from(LIMIT)?.to_be_bytes().to_vec();
    packet.resize(LIMIT + 2, 0x61);
    let mut source = packet.as_slice();
    assert_eq!(trace_read(&mut source, &mut buf)?, Some(LIMIT));
    assert_eq!(buf.as_slice(), &packet[2..]);
    assert_eq!(trace_read(&mut source, &mut buf)?, None);
    Ok(())
}
