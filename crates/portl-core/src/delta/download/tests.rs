use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, ensure};
use iroh::endpoint::ReadError;
use proptest::{prelude::*, test_runner::RngSeed};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
use tokio::sync::Notify;
use tokio::time::timeout;

use super::super::{
    History, MAX_BODY, Stats, Version,
    history::Exchange,
    record,
    response::{Kind, Span},
};
use super::{Decoder, Encoder, LIMIT, ReplyReadError, Report, decode, encode};

const WATCHDOG: Duration = Duration::from_secs(3);
const END: [u8; 2] = [0, 0];
const GET: &[u8] = b"GET /events HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
const SSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n";
const TRAILERS: &[u8] = b"X-Stream-Checksum: example\r\n\r\n";
const UPGRADE: &[u8] = b"GET /events HTTP/1.1\r\nHost: example.invalid\r\n\
    Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n";
const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
const ZSTD_HEADER: [u8; 6] = [0x28, 0xb5, 0x2f, 0xfd, 0, 0x28];

fn exchange() -> Exchange {
    Exchange::new(History::default(), "example.invalid", 8317, Version::V3)
}

struct Endpoints {
    client: Exchange,
    agent: Exchange,
}

impl Endpoints {
    fn new() -> Self {
        Self {
            client: exchange(),
            agent: exchange(),
        }
    }

    async fn upload(&self, request: &[u8]) -> Result<Stats> {
        let mut wire = Vec::new();
        let stats = record::encode(request, &mut wire, &self.client).await?;
        let mut output = Vec::new();
        record::decode(wire.as_slice(), &mut output, &self.agent).await?;
        assert!(output == request);
        Ok(stats)
    }
}

fn post(user: &str) -> Vec<u8> {
    let body = format!(r#"{{"input":"{}"}}"#, "listen for updates ".repeat(128));
    format!(
        "POST /v1/responses HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/json\r\n\
         Authorization: Bearer example\r\nSession_id: {user}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len(),
    )
    .into_bytes()
}

fn length_head(len: usize) -> String {
    format!("{SSE}Content-Length: {len}\r\n\r\n")
}

struct Segmented<'a> {
    bytes: &'a [u8],
    widths: &'a [usize],
}

impl<'a> Segmented<'a> {
    fn new(bytes: &'a [u8], widths: &'a [usize]) -> Self {
        Self { bytes, widths }
    }
}

impl AsyncRead for Segmented<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let width = self.widths.first().copied().unwrap_or(usize::MAX);
        if self.widths.len() > 1 {
            self.widths = &self.widths[1..];
        }
        let n = width.min(self.bytes.len()).min(output.remaining());
        let (part, rest) = self.bytes.split_at(n);
        output.put_slice(part);
        self.bytes = rest;
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form {
    Raw,
    Literal,
    Compressed,
}

fn fields(tag: u16) -> (Form, usize) {
    let form = match tag & 0xc000 {
        0 => Form::Raw,
        0x4000 => Form::Literal,
        0x8000 => Form::Compressed,
        _ => panic!("reserved record form in encoder output"),
    };
    (form, usize::from(tag & 0x3fff))
}

struct Packet<'a> {
    form: Form,
    logical: usize,
    payload: &'a [u8],
}

fn packets(mut wire: &[u8]) -> Vec<Packet<'_>> {
    let mut records = Vec::new();
    while wire != END {
        let (tag, mut rest) = wire.split_first_chunk::<2>().expect("record or end marker");
        let (form, len) = fields(u16::from_be_bytes(*tag));
        assert_ne!(len, 0, "zero-length record before end marker");
        let logical = if form == Form::Compressed {
            let (plain, tail) = rest.split_first_chunk::<2>().expect("decoded length");
            rest = tail;
            usize::from(u16::from_be_bytes(*plain))
        } else {
            len
        };
        let (payload, tail) = rest.split_at(len);
        records.push(Packet {
            form,
            logical,
            payload,
        });
        wire = tail;
    }
    records
}

async fn verify_download(
    wire: &[u8],
    reply: &[u8],
    widths: &[usize],
    client: &Exchange,
) -> Result<Report> {
    let mut output = Vec::new();
    let report = decode(Segmented::new(wire, widths), &mut output, client).await?;
    let records = packets(wire);
    let compressed = records
        .iter()
        .filter(|packet| packet.form == Form::Compressed)
        .map(|packet| packet.logical as u64)
        .sum::<u64>();
    assert!(output == reply);
    assert_eq!(report.logical, reply.len() as u64);
    assert_eq!(report.framed, wire.len() as u64);
    assert_eq!(report.records, records.len() as u64);
    assert_eq!(report.compressed, compressed);
    Ok(report)
}

fn event() -> Vec<u8> {
    b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"example\"}\n\n".repeat(32)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        rng_seed: RngSeed::Fixed(0x646f_776e_6c6f_6164),
        failure_persistence: None,
        max_shrink_iters: 32,
        ..ProptestConfig::default()
    })]

    #[test]
    fn real_upload_observer_round_trips_arbitrarily_segmented_downloads(
        data in prop::collection::vec(any::<u8>(), 32..384),
        tcp_reads in prop_oneof![Just(vec![1]), Just(vec![LIMIT]), prop::collection::vec(1_usize..384, 1..24)],
        wire_reads in prop_oneof![Just(vec![1]), Just(vec![LIMIT]), prop::collection::vec(1_usize..97, 1..24)],
        chunked in any::<bool>(),
        scoped in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            timeout(WATCHDOG, async {
                let peers = Endpoints::new();
                let request = post("reader");
                peers.upload(if scoped { &request } else { GET }).await?;
                let body = [b"data: ", data.as_slice(), b"\n\n"].concat().repeat(4);
                let head = if chunked {
                    format!("{SSE}Transfer-Encoding: chunked\r\nTrailer: X-Stream-Checksum\r\n\r\n")
                } else {
                    length_head(body.len() * 2)
                };
                let mut reply = head.as_bytes().to_vec();
                for _ in 0..2 {
                    if chunked {
                        reply.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                    }
                    reply.extend_from_slice(&body);
                    if chunked {
                        reply.extend_from_slice(b"\r\n");
                    }
                }
                let body_end = reply.len();
                if chunked {
                    reply.extend_from_slice(b"0\r\n");
                    reply.extend_from_slice(TRAILERS);
                }
                let mut wire = Vec::new();
                encode(Segmented::new(&reply, &tcp_reads), &mut wire, &peers.agent).await?;
                verify_download(&wire, &reply, &wire_reads, &peers.client).await?;
                let mut offset = 0;
                let mut eligible = 0;
                for packet in packets(&wire) {
                    let end = offset + packet.logical;
                    if packet.form != Form::Raw {
                        assert!(offset >= head.len());
                        // The terminating chunk-size line may still belong to the scope.
                        assert!(end <= body_end + if chunked { 3 } else { 0 });
                        eligible += packet.logical;
                    }
                    offset = end;
                }
                ensure!(eligible != 0, "a supported SSE body was sent entirely raw");
                Ok(())
            }).await?
        }).map_err(|error: anyhow::Error| TestCaseError::fail(error.to_string()))?;
    }
}

#[tokio::test]
async fn response_head_and_first_event_do_not_wait_for_another_read() -> Result<()> {
    let peers = Endpoints::new();
    peers.upload(GET).await?;
    let body = event();
    let head = length_head(body.len());
    let (mut origin, input) = duplex(2 * LIMIT);
    let (mut wire, recv) = duplex(32);
    let (mut sink, mut caller) = duplex(16);

    let bridge = async {
        encode(input, &mut wire, &peers.agent).await?;
        wire.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let client = decode(recv, &mut sink, &peers.client);
    let driver = async {
        origin.write_all(head.as_bytes()).await?;
        let mut output = vec![0; head.len()];
        caller.read_exact(&mut output).await?;
        assert_eq!(output, head.as_bytes());

        origin.write_all(&body).await?;
        output.resize(body.len(), 0);
        caller.read_exact(&mut output).await?;
        assert_eq!(output, body);
        // No second read or FIN was available until the first event arrived.
        origin.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let ((), report, ()) =
        timeout(WATCHDOG, async { tokio::try_join!(bridge, client, driver) }).await??;
    assert_eq!(report.compressed, body.len() as u64);
    timeout(WATCHDOG, async {
        sink.write_all(b"!").await?;
        assert_eq!(caller.read_u8().await?, b'!');
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

fn compressed_payload(input: &[u8]) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    Encoder::default().push(
        input,
        Span {
            kind: Kind::Sse,
            range: 0..input.len(),
        },
        &mut wire,
    )?;
    wire.extend_from_slice(&END);
    let records = packets(&wire);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].form, Form::Compressed);
    Ok(records[0].payload.to_vec())
}

fn compressed_record(payload: &[u8], plain_len: usize) -> Vec<u8> {
    let mut wire = (0x8000 | u16::try_from(payload.len()).unwrap())
        .to_be_bytes()
        .to_vec();
    wire.extend_from_slice(&u16::try_from(plain_len).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

struct ProbeEof<'a, R> {
    reader: R,
    remaining: usize,
    waiting: &'a Notify,
}

impl<R: AsyncRead + Unpin> AsyncRead for ProbeEof<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 && output.remaining() != 0 {
            self.waiting.notify_one();
        }
        let filled = output.filled().len();
        let poll = Pin::new(&mut self.reader).poll_read(cx, output);
        self.remaining -= output.filled().len() - filled;
        poll
    }
}

#[tokio::test]
async fn prefetched_raw_prefix_and_complete_compressed_record_dispatch_without_fin() -> Result<()> {
    let body = event();
    let packet = compressed_record(&compressed_payload(&body)?, body.len());
    let (mut transport, recv) = duplex(LIMIT);
    let waiting = Notify::new();
    let recv = ProbeEof {
        reader: recv,
        remaining: b"rst".len() + packet.len() + END.len(),
        waiting: &waiting,
    };
    let (mut writer, mut caller) = duplex(32);
    let state = exchange();
    // Match BufferedRecv after ACK handling: prefetched record header and raw
    // payload prefix are available; the rest depends on the live stream.
    let prefix = [0, 5, b'f', b'i'];
    let bridge = decode(prefix.as_slice().chain(recv), &mut writer, &state);
    let driver = async {
        let mut output = [0; 2];
        caller.read_exact(&mut output).await?;
        assert_eq!(&output, b"fi");
        transport.write_all(b"rst").await?;
        let (start, end) = packet.split_at(packet.len() - 1);
        transport.write_all(start).await?;
        let mut output = [0; 3];
        caller.read_exact(&mut output).await?;
        assert_eq!(&output, b"rst");
        transport.write_all(end).await?;
        let mut output = vec![0; body.len()];
        caller.read_exact(&mut output).await?;
        assert_eq!(output, body);

        transport.write_all(&END).await?;
        // Give FIN only after the decoder consumes END and tries to read more.
        waiting.notified().await;
        transport.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (report, ()) = timeout(WATCHDOG, async { tokio::try_join!(bridge, driver) }).await??;
    assert_eq!(report.compressed, body.len() as u64);
    assert_eq!(report.logical, (5 + body.len()) as u64);
    assert_eq!(report.records, 2);
    Ok(())
}

async fn read_response(mut reader: impl AsyncRead + Unpin, mut logical: usize) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    while logical != 0 {
        let tag = reader.read_u16().await?;
        let (form, len) = fields(tag);
        wire.extend_from_slice(&tag.to_be_bytes());
        let plain = if form == Form::Compressed {
            let plain = reader.read_u16().await?;
            wire.extend_from_slice(&plain.to_be_bytes());
            usize::from(plain)
        } else {
            len
        };
        ensure!(
            (1..=logical).contains(&plain),
            "record crossed response boundary"
        );
        let start = wire.len();
        wire.resize(start + len, 0);
        reader.read_exact(&mut wire[start..]).await?;
        logical -= plain;
    }
    wire.extend_from_slice(&END);
    Ok(wire)
}

#[tokio::test]
async fn keep_alive_user_switch_starts_a_fresh_epoch_and_preserves_each_upload_history()
-> Result<()> {
    let peers = Endpoints::new();
    let requests = [post("first-user"), post("second-user")];
    let body = event();
    let head = length_head(body.len());
    let reply = [head.as_bytes(), &body].concat();
    let (mut origin, input) = duplex(2 * LIMIT);
    let (mut wire, mut reader) = duplex(LIMIT);
    let bridge = async {
        encode(input, &mut wire, &peers.agent).await?;
        wire.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let driver = async {
        let mut stream = Vec::new();
        for (user, warm) in [(0, false), (1, false), (0, true), (1, true)] {
            let stats = peers.upload(&requests[user]).await?;
            assert_eq!(stats.independent, u64::from(!warm));
            assert_eq!(stats.deltas, u64::from(warm));
            origin.write_all(&reply).await?;
            // Each response, cut out of one ongoing encoder, must be decodable
            // from an empty compression context, even when bodies are identical.
            let response = read_response(&mut reader, reply.len()).await?;
            stream.extend_from_slice(&response[..response.len() - END.len()]);
            let report = verify_download(&response, &reply, &[1, 29], &peers.client).await?;
            assert_eq!(report.compressed, body.len() as u64);
        }
        origin.shutdown().await?;
        assert_eq!(reader.read_u16().await?, 0);
        assert_eq!(reader.read(&mut [0]).await?, 0);
        stream.extend_from_slice(&END);
        // The persistent decoder must also discard the previous epoch at
        // each raw head; it must not rely on the upload observer to do so.
        verify_download(&stream, &reply.repeat(4), &[13, 37], &exchange()).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(WATCHDOG, async { tokio::try_join!(bridge, driver) }).await??;
    Ok(())
}

async fn streamed_post_exchange(headers: &str, pieces: &[&[u8]], eligible: bool) -> Result<()> {
    let peers = Endpoints::new();
    let head = format!("POST /v1/responses HTTP/1.1\r\nHost: example.invalid\r\n{headers}\r\n\r\n");
    let small = post("reader");
    let body = event();
    let reply = [length_head(body.len()).as_bytes(), &body].concat();
    let (mut caller, input) = duplex(LIMIT);
    let (mut wire, recv) = duplex(LIMIT);
    let (mut sink, mut origin) = duplex(LIMIT);
    let bridge = async {
        let stats = record::encode(input, &mut wire, &peers.client).await?;
        wire.shutdown().await?;
        Ok::<_, anyhow::Error>(stats)
    };
    let agent = record::decode(recv, &mut sink, &peers.agent);
    let driver = async {
        let mut output = vec![0; LIMIT];
        caller.write_all(head.as_bytes()).await?;
        // The origin must receive the head before any body is available,
        // without waiting for the ordinary JSON buffering deadline.
        timeout(
            Duration::from_millis(150),
            origin.read_exact(&mut output[..head.len()]),
        )
        .await??;
        assert_eq!(&output[..head.len()], head.as_bytes());

        let next = [small.as_slice()];
        for request in [pieces, &next, &next] {
            // Make each piece arrive at a fresh read, including any request
            // lookalike in the body. Keep the same upload codecs throughout.
            for part in request.iter().flat_map(|piece| piece.chunks(LIMIT)) {
                caller.write_all(part).await?;
                origin.read_exact(&mut output[..part.len()]).await?;
                assert!(&output[..part.len()] == part);
            }
            let mut response = Vec::new();
            encode(reply.as_slice(), &mut response, &peers.agent).await?;
            let report = verify_download(&response, &reply, &[11, 31], &peers.client).await?;
            if eligible {
                assert_eq!(report.compressed, body.len() as u64);
            } else {
                assert!(packets(&response).iter().all(|p| p.form == Form::Raw));
            }
        }
        caller.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (stats, (), ()) =
        timeout(WATCHDOG, async { tokio::try_join!(bridge, agent, driver) }).await??;
    let first = head.len() + pieces.iter().map(|piece| piece.len()).sum::<usize>();
    assert_eq!(stats.upstream_bytes, (first + 2 * small.len()) as u64);
    assert_eq!(
        stats.raw_bytes,
        if eligible {
            first as u64
        } else {
            stats.upstream_bytes
        }
    );
    // Only the first *small* request can publish a base for the second.
    assert_eq!(stats.independent, u64::from(eligible));
    assert_eq!(stats.deltas, u64::from(eligible));
    Ok(())
}

#[tokio::test]
async fn streamed_posts_preserve_sse_and_resume_upload_history_at_content_length() -> Result<()> {
    let large = vec![b'x'; MAX_BODY];
    let encoded = zstd::encode_all(b"{\"input\":\"example\"}".as_slice(), 1)?;
    let fake =
        b"POST /fake HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\n\r\n";
    for (headers, pieces) in [
        ("application/json", &[b"\"".as_slice(), &large, b"\""][..]),
        (
            "application/json\r\nContent-Encoding: zstd",
            &[encoded.as_slice()][..],
        ),
        ("application/octet-stream", &[fake.as_slice(), b"{}"][..]),
    ] {
        let len = pieces.iter().map(|piece| piece.len()).sum::<usize>();
        let headers = format!("Content-Type: {headers}\r\nContent-Length: {len}");
        streamed_post_exchange(&headers, pieces, true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn ambiguous_post_framing_never_resynchronizes_sse_or_upload_history() -> Result<()> {
    for (framing, body) in [
        ("Content-Length: 02", b"{}".as_slice()),
        ("Content-Length: 2\r\nContent-Length: 2", b"{}"),
        ("Transfer-Encoding: chunked", b"2\r\n{}\r\n0\r\n\r\n"),
    ] {
        let headers = format!("Content-Type: application/json\r\n{framing}");
        streamed_post_exchange(&headers, &[body], false).await?;
    }
    Ok(())
}

#[tokio::test]
async fn unsupported_or_malformed_responses_remain_opaque_at_the_download_boundary() -> Result<()> {
    let payload = "data: example\n\n".repeat(80);
    let length = format!("Content-Length: {}\r\n\r\n", payload.len());
    let gzip = format!("{SSE}Content-Encoding: gzip\r\n{length}{payload}");
    let charset = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=latin1\r\n{length}{payload}"
    );
    let sensitive = format!("{SSE}Set-Cookie: internal=example\r\n{length}{payload}");
    let duplicate = format!("{SSE}Content-Length: 1\r\n{length}{payload}");
    let bad_chunk = format!("{SSE}Transfer-Encoding: chunked\r\n\r\nxyz\r\n{payload}");
    let extension = format!(
        "{SSE}Transfer-Encoding: chunked\r\n\r\n{:x};id=abc\r\n{payload}\r\n0\r\n\r\n",
        payload.len()
    );
    let no_body = format!("{}{}", length_head(0), payload);
    let rejected_upgrade = format!("{SWITCH}Sec-WebSocket-Extensions: unknown\r\n\r\n{payload}");
    for (request, reply) in [
        (GET, gzip),
        (GET, charset),
        (GET, sensitive),
        (GET, duplicate),
        (GET, bad_chunk),
        (GET, extension),
        (GET, no_body),
        (UPGRADE, rejected_upgrade),
    ] {
        let peers = Endpoints::new();
        peers.upload(request).await?;
        let mut wire = Vec::new();
        encode(reply.as_bytes(), &mut wire, &peers.agent).await?;
        verify_download(&wire, reply.as_bytes(), &[11, 31], &peers.client).await?;
        // A chunk-size prefix seen before the extension is harmless; its
        // value and everything after it must remain raw.
        let protected = reply.find(";id=").map_or(0, |start| start + 4);
        let mut offset = 0;
        for packet in packets(&wire) {
            offset += packet.logical;
            assert!(packet.form == Form::Raw || offset <= protected);
        }
    }
    let mut wire = Vec::new();
    encode(&[][..], &mut wire, &exchange()).await?;
    assert_eq!(wire, END);
    verify_download(&wire, &[], &[1], &exchange()).await?;
    Ok(())
}

struct FailedIo(fn() -> io::Error);

impl AsyncRead for FailedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err((self.0)()))
    }
}

impl AsyncWrite for FailedIo {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err((self.0)()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unreachable!()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unreachable!()
    }
}

#[tokio::test]
async fn reply_read_failures_keep_only_the_transport_class() {
    for prefix in [
        b"".as_slice(),
        b"\0\x02x",
        b"\x80\x04",
        b"\x80\x04\0\x02x",
        &END,
    ] {
        let reset = FailedIo(|| io::Error::other(ReadError::Reset(731_529_u32.into())));
        let error = decode(prefix.chain(reset), &mut Vec::new(), &exchange())
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ReplyReadError>(),
            Some(ReplyReadError::Reset)
        ));
        assert!(!error.is::<io::Error>());
        assert!(!format!("{error:#} {error:?}").contains("731529"));
    }

    let closed = FailedIo(|| io::Error::other("private close reason"));
    let error = decode(closed, &mut Vec::new(), &exchange())
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<ReplyReadError>(),
        Some(ReplyReadError::Closed)
    ));
    assert!(!error.is::<io::Error>());
    assert!(!format!("{error:#} {error:?}").contains("private close reason"));
}

#[tokio::test]
async fn raw_and_compressed_reply_writes_keep_only_the_local_error_kind() -> Result<()> {
    let body = event();
    let compressed = compressed_record(&compressed_payload(&body)?, body.len());
    for wire in [b"\0\x03raw".as_slice(), &compressed] {
        let mut writer = FailedIo(|| io::Error::new(io::ErrorKind::BrokenPipe, "private detail"));
        let error = decode(wire, &mut writer, &exchange()).await.unwrap_err();
        let local = error.downcast_ref::<io::Error>().unwrap();
        assert_eq!(local.kind(), io::ErrorKind::BrokenPipe);
        assert!(local.get_ref().is_none());
        assert!(!error.is::<ReplyReadError>());
        assert!(!format!("{error:#} {error:?}").contains("private detail"));
    }
    Ok(())
}

#[tokio::test]
async fn every_truncation_rejects_without_discarding_raw_prefix_or_dispatching_unchecked_compression()
-> Result<()> {
    let body = event();
    let compressed = compressed_record(&compressed_payload(&body)?, body.len());
    let raw = b"\0\x04raw!";
    let wire = [raw.as_slice(), &compressed, &END].concat();
    for cut in 0..wire.len() {
        let mut output = Vec::new();
        let error = decode(&wire[..cut], &mut output, &exchange())
            .await
            .unwrap_err();
        assert!(!error.is::<ReplyReadError>());
        assert!(!error.is::<io::Error>());
        let raw_count = cut.saturating_sub(2).min(4);
        if cut >= raw.len() + compressed.len() {
            assert_eq!(&output[..4], &raw[2..]);
            assert_eq!(&output[4..], &body);
        } else {
            assert_eq!(output, raw[2..2 + raw_count]);
        }
    }
    let with_tail = [wire.as_slice(), &[0]].concat();
    let mut output = Vec::new();
    assert!(
        decode(with_tail.as_slice(), &mut output, &exchange())
            .await
            .is_err()
    );
    assert_eq!(output, [&raw[2..], &body].concat());
    Ok(())
}

#[tokio::test]
async fn invalid_record_lengths_fail_while_transport_is_still_open() -> Result<()> {
    let invalid = [
        &[0x20, 0x01][..],      // raw length exceeds the read cap
        &[0x40, 0x00],          // zero-length literal
        &[0x40, 0x11],          // oversized tiny literal
        &[0xc0, 0x01],          // both record flags set
        &[0x80, 0x00, 0, 1],    // zero compressed bytes
        &[0xbf, 0xff, 0, 1],    // compressed bytes exceed the wire cap
        &[0x80, 0x10, 0, 0],    // zero logical bytes
        &[0x80, 0x10, 0x20, 1], // logical bytes exceed the read cap
    ];
    timeout(WATCHDOG, async {
        for header in invalid {
            let (transport, recv) = duplex(1);
            let mut output = Vec::new();
            assert!(
                decode(header.chain(recv), &mut output, &exchange())
                    .await
                    .is_err()
            );
            assert!(output.is_empty());
            drop(transport);
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn malformed_zstd_epochs_and_output_bombs_do_not_dispatch() -> Result<()> {
    let body = event();
    let payload = compressed_payload(&body)?;
    let mut wide_window = payload.clone();
    wide_window[5] = 0x30; // 64 KiB, above this protocol's 32 KiB cap.
    let mut bad_magic = payload.clone();
    bad_magic[0] ^= 1;
    let mut reserved_block = ZSTD_HEADER.to_vec();
    reserved_block.extend_from_slice(&[0x06, 0, 0]);
    let mut finished_frame = ZSTD_HEADER.to_vec();
    finished_frame.extend_from_slice(&[0x09, 0, 0, b'x']); // final raw block
    let finished_twice = [finished_frame.as_slice(), &finished_frame].concat();
    let duplicate_frame = [payload.as_slice(), &payload].concat();
    let full_read = compressed_payload(&vec![b'x'; LIMIT])?;
    let mut rle_bomb = ZSTD_HEADER.to_vec();
    let block = (u32::try_from(LIMIT)? * 4) << 3 | 2;
    rle_bomb.extend_from_slice(&block.to_le_bytes()[..3]);
    rle_bomb.push(b'x');
    for (bad, plain) in [
        (bad_magic.as_slice(), body.len()),
        (&wide_window, body.len()),
        (&reserved_block, 1),
        (&finished_frame, 1),
        (&finished_twice, 2),
        (&duplicate_frame, body.len() * 2),
        (&payload[..payload.len() - 1], body.len()),
        (&payload, body.len() + 1),
        (&full_read, 1), // complete valid compressed data, expands past its declared length
        (&rle_bomb, LIMIT), // one physical byte declares 32 KiB of decoded data
    ] {
        let packet = compressed_record(bad, plain);
        let wire = [b"\0\x03raw".as_slice(), &packet, &END].concat();
        let mut output = Vec::new();
        assert!(
            decode(wire.as_slice(), &mut output, &exchange())
                .await
                .is_err()
        );
        assert_eq!(output, b"raw");
    }
    let packet = compressed_record(&payload, body.len());
    let unexpected_epoch = [packet.as_slice(), &packet, &END].concat();
    let mut output = Vec::new();
    assert!(
        decode(unexpected_epoch.as_slice(), &mut output, &exchange())
            .await
            .is_err()
    );
    assert_eq!(output, body);
    Ok(())
}

#[tokio::test]
async fn tiny_eligible_literal_does_not_reset_an_epoch() -> Result<()> {
    let peers = Endpoints::new();
    peers.upload(GET).await?;
    let body = event();
    let tiny = b": ping\n\n";
    let head = length_head(2 * body.len() + tiny.len());
    let reply = [head.as_bytes(), &body, tiny, &body].concat();
    let mut wire = Vec::new();
    let reads = [head.len(), body.len(), tiny.len(), body.len()];
    encode(Segmented::new(&reply, &reads), &mut wire, &peers.agent).await?;
    verify_download(&wire, &reply, &[1], &peers.client).await?;
    let packets = packets(&wire);
    assert_eq!(
        packets.iter().map(|p| p.form).collect::<Vec<_>>(),
        [Form::Raw, Form::Compressed, Form::Literal, Form::Compressed,]
    );
    assert_eq!(packets[2].payload, tiny);
    let mut epoch = Decoder::default();
    assert_eq!(epoch.unpack(packets[1].payload, packets[1].logical)?, body);
    assert_eq!(epoch.unpack(packets[3].payload, packets[3].logical)?, body);
    epoch.reset();
    assert!(
        epoch
            .unpack(packets[3].payload, packets[3].logical)
            .is_err()
    );
    Ok(())
}

fn pmd_frame(clear: &[u8]) -> Vec<u8> {
    // Valid permessage-deflate payload: a non-final stored block, followed by
    // the surviving byte of the empty sync-flush block (RFC 7692 removes 4).
    let len = u16::try_from(clear.len()).unwrap();
    let mut frame = vec![0xc1, 126];
    frame.extend_from_slice(&(len + 6).to_be_bytes());
    frame.push(0);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&(!len).to_le_bytes());
    frame.extend_from_slice(clear);
    frame.push(0);
    frame
}

#[tokio::test]
async fn pmd_entropy_disables_expansion_only_after_the_adaptive_checkpoint() -> Result<()> {
    let switch = format!(
        "{SWITCH}Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n"
    );
    let mut random = StdRng::seed_from_u64(0x706d_6421);
    let mut clear = vec![0; LIMIT - 10];
    let mut entropy = Vec::new();
    for _ in 0..6 {
        random.fill_bytes(&mut clear);
        entropy.extend_from_slice(&pmd_frame(&clear));
    }
    clear.fill(b'x');
    let later = pmd_frame(&clear);
    for (reads, expected) in [(3, Form::Compressed), (6, Form::Raw)] {
        let peers = Endpoints::new();
        peers.upload(UPGRADE).await?;
        let reply = [switch.as_bytes(), &entropy[..reads * LIMIT], &later].concat();
        let mut wire = Vec::new();
        encode(
            Segmented::new(&reply, &[switch.len(), LIMIT]),
            &mut wire,
            &peers.agent,
        )
        .await?;
        verify_download(&wire, &reply, &[203, 89], &peers.client).await?;
        let records = packets(&wire);
        assert_eq!(records[0].form, Form::Raw);
        assert_eq!(records[0].payload, switch.as_bytes());
        assert_eq!(records[1].form, Form::Compressed);
        assert_eq!(records.last().unwrap().form, expected);
        if expected == Form::Raw {
            assert_eq!(records.last().unwrap().payload, later);
        }
    }
    Ok(())
}

#[tokio::test]
async fn cancelling_backpressured_encoder_neither_reads_ahead_nor_finishes() -> Result<()> {
    let input = vec![b'X'; 2 * LIMIT];
    let mut reader = Segmented::new(&input, &[LIMIT]);
    let (mut writer, mut transport) = duplex(8);
    let state = exchange();
    let mut sent = vec![0];
    timeout(WATCHDOG, async {
        tokio::select! {
            biased;
            _ = encode(&mut reader, &mut writer, &state) => panic!("encoder did not respect backpressure"),
            result = transport.read_exact(&mut sent) => result,
        }
    }).await??;
    assert_eq!(reader.bytes.len(), LIMIT, "encoder read past blocked write");
    drop(writer);
    transport.read_to_end(&mut sent).await?;
    let record_prefix = [u16::try_from(LIMIT)?.to_be_bytes().as_slice(), &input[..8]].concat();
    assert_eq!(sent, record_prefix[..sent.len()]);
    assert!((1..=9).contains(&sent.len()));
    Ok(())
}

#[tokio::test]
async fn cancelling_backpressured_decoder_does_not_consume_next_record() -> Result<()> {
    let body = event();
    let packet = compressed_record(&compressed_payload(&body)?, body.len());
    let after = b"\0\x04next\0\0";
    let wire = [packet.as_slice(), after].concat();
    let mut reader = Segmented::new(&wire, &[11]);
    let (mut writer, mut caller) = duplex(8);
    let state = exchange();
    let mut sent = vec![0];
    timeout(WATCHDOG, async {
        tokio::select! {
            biased;
            _ = decode(&mut reader, &mut writer, &state) => panic!("decoder did not respect backpressure"),
            result = caller.read_exact(&mut sent) => result,
        }
    }).await??;
    assert_eq!(reader.bytes, after, "decoder read past blocked write");
    drop(writer);
    caller.read_to_end(&mut sent).await?;
    assert_eq!(sent, body[..sent.len()]);
    assert!((1..=9).contains(&sent.len()));
    Ok(())
}
