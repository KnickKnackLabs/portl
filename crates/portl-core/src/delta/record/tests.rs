use std::future::ready;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use tokio::io::duplex;

use super::*;
use crate::delta::History;

fn exchange() -> Exchange {
    Exchange::new(History::default(), "localhost", 8317)
}

async fn encode_bytes(input: &[u8]) -> Result<(Vec<u8>, Stats)> {
    let mut wire = Vec::new();
    let stats = encode(input, &mut wire, &exchange()).await?;
    assert_eq!(stats.upstream_bytes, input.len() as u64);
    assert_eq!(stats.framed_bytes, wire.len() as u64);
    Ok((wire, stats))
}

async fn round_trip(input: &[u8]) -> Result<Stats> {
    let (wire, stats) = encode_bytes(input).await?;
    let mut output = Vec::new();
    decode(wire.as_slice(), &mut output, &exchange()).await?;
    assert!(output == input);
    Ok(stats)
}

fn post() -> Vec<u8> {
    let body = format!(r#"{{"input":"{}"}}"#, "hello".repeat(16_384));
    format!(
        "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn opaque_stream_crosses_record_boundaries() -> Result<()> {
    let bytes = vec![0xff; 2 * MAX_RAW + 17];
    let stats = round_trip(&bytes).await?;
    assert_eq!(stats.raw_bytes, stats.upstream_bytes);
    Ok(())
}

#[tokio::test]
async fn clean_end_needs_marker_and_fin_but_does_not_close_writer() -> Result<()> {
    let mut output = Vec::new();
    for invalid in [&[][..], &[END, END], &[RAW, 0, 0, 0, 2, 1]] {
        assert!(decode(invalid, &mut output, &exchange()).await.is_err());
    }
    assert!(output.is_empty());
    let (mut tx, rx) = duplex(32);
    tx.write_all(&[RAW, 0, 0, 0, 1, 42, END]).await?;
    let state = exchange();
    {
        let read = decode(rx, &mut output, &state);
        tokio::pin!(read);
        tokio::select! {
            biased;
            _ = &mut read => panic!("accepted marker before transport FIN"),
            () = ready(()) => {}
        }
        tx.shutdown().await?;
        read.await?;
    }
    assert_eq!(output, [42]);
    Ok(())
}

#[tokio::test]
async fn independent_post_and_cancelled_payload() -> Result<()> {
    let request = post();
    let stats = round_trip(&request).await?;
    assert_eq!(stats.independent, 1);
    assert!(stats.framed_bytes < stats.upstream_bytes);

    let (wire, _) = encode_bytes(&request).await?;
    let (mut tx, rx) = duplex(wire.len());
    tx.write_all(&wire[..wire.len() - 2]).await?;
    let mut output = Vec::new();
    let exchange_state = exchange();
    tokio::select! {
        biased;
        _ = decode(rx, &mut output, &exchange_state) => panic!("incomplete payload did not wait"),
        () = ready(()) => {}
    }
    assert!(output.is_empty());
    Ok(())
}

fn frame(input: &mut Vec<u8>, opcode: u8, key: [u8; 4], body: &[u8]) -> Result<()> {
    input.push(opcode);
    if body.len() < 126 {
        input.push(0x80 | u8::try_from(body.len())?);
    } else if let Ok(len) = u16::try_from(body.len()) {
        input.push(0xfe);
        input.put_u16(len);
    } else {
        input.push(0xff);
        input.put_u64(body.len() as u64);
    }
    input.extend_from_slice(&key);
    input.extend(body.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    Ok(())
}

#[tokio::test]
async fn masked_text_survives_raw_control_and_tiny_fallback() -> Result<()> {
    let mut input = b"GET /v1/responses HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        .to_vec();
    let text = b"message ".repeat(9000);
    frame(&mut input, 0x81, [5, 6, 7, 8], &text)?;
    frame(&mut input, 0x89, [9, 10, 11, 12], b"ping")?;
    frame(&mut input, 0x81, [2, 3, 5, 7], b"{}")?;
    frame(&mut input, 0x81, [255, 0, 1, 2], &text[..4096])?;
    let stats = round_trip(&input).await?;
    assert_eq!(stats.independent + stats.deltas, 2);
    assert!(stats.raw_bytes > 0);
    Ok(())
}

#[tokio::test]
async fn invalid_mask_length_never_dispatches_a_header() -> Result<()> {
    let body = vec![b'a'; 1024];
    let encoded = codec::encode(&body, None)?;
    let head = [0x81, 0x80, 1, 2, 3, 4];
    let mut wire = prefix(WS, 1, &head, &encoded)?.to_vec();
    wire.extend_from_slice(&head);
    wire.extend_from_slice(&encoded.payload);
    wire.push(END);
    let mut output = Vec::new();
    assert!(
        decode(wire.as_slice(), &mut output, &exchange())
            .await
            .is_err()
    );
    assert!(output.is_empty());
    Ok(())
}

#[tokio::test]
async fn missing_anchor_and_corruption_never_dispatch_or_replay() -> Result<()> {
    let request = post();
    let (wire, _) = encode_bytes(&request).await?;
    let mut missing = wire.clone();
    missing[3..11].copy_from_slice(&9_u64.to_be_bytes());
    missing[11..19].copy_from_slice(&1_u64.to_be_bytes());
    let head_len = usize::from(u16::from_be_bytes([wire[1], wire[2]]));
    let head = &wire[COMPRESSED_OVERHEAD..][..head_len];
    let check = guard(&missing[..GUARD_OFFSET], head);
    missing[GUARD_OFFSET..COMPRESSED_OVERHEAD].copy_from_slice(&check.to_be_bytes());
    let mut bad_header = wire.clone();
    bad_header[COMPRESSED_OVERHEAD] ^= 1;
    let mut bad_payload = wire.clone();
    bad_payload[COMPRESSED_OVERHEAD + head_len] ^= 1;
    for invalid in [missing, bad_header, bad_payload] {
        let mut pair = wire[..wire.len() - 1].to_vec();
        pair.extend_from_slice(&invalid);
        let mut output = Vec::new();
        assert!(
            decode(pair.as_slice(), &mut output, &exchange())
                .await
                .is_err()
        );
        assert!(output == request);
    }
    Ok(())
}

#[tokio::test]
async fn oversized_lengths_rejected_before_waiting_for_data() -> Result<()> {
    let (wire, _) = encode_bytes(&post()).await?;
    let header = &wire[..COMPRESSED_OVERHEAD];
    let mut cases = vec![vec![RAW, 255, 255, 255, 255]];
    for field in [1..3, 3..7] {
        let mut invalid = vec![PLAIN; PLAIN_OVERHEAD];
        invalid[field].fill(255);
        cases.push(invalid);
    }
    for field in [1..3, 23..27, 35..39] {
        let mut invalid = header.to_vec();
        invalid[field].fill(255);
        cases.push(invalid);
    }
    for invalid in cases {
        let (mut tx, rx) = duplex(invalid.len());
        tx.write_all(&invalid).await?;
        let state = exchange();
        let mut output = Vec::new();
        tokio::select! {
            biased;
            result = decode(rx, &mut output, &state) => assert!(result.is_err()),
            () = ready(()) => panic!("waited for an oversized payload"),
        }
        assert!(output.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn unprofitable_encoded_frame_restores_the_original_mask() -> Result<()> {
    let mut input = b"GET /v1/responses HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        .to_vec();
    // The body alone compresses, but the whole record would expand.
    frame(
        &mut input,
        0x81,
        [12, 9, 4, 20],
        &[b'x'; COMPRESSED_OVERHEAD + 1],
    )?;
    let stats = round_trip(&input).await?;
    assert_eq!(stats.raw_bytes, stats.upstream_bytes);
    Ok(())
}

#[tokio::test]
async fn tcp_write_failure_after_partial_dispatch_is_terminal() -> Result<()> {
    let request = post();
    let (wire, _) = encode_bytes(&request).await?;
    let (mut writer, mut reader) = duplex(256);
    let state = exchange();
    let receive = async move {
        let mut prefix = [0; 128];
        reader.read_exact(&mut prefix).await?;
        drop(reader);
        Ok::<_, io::Error>(prefix)
    };
    let send = async move { decode(wire.as_slice(), &mut writer, &state).await };
    let (result, received) = tokio::join!(send, receive);
    assert!(result.is_err());
    assert!(received? == request[..128]);
    Ok(())
}

fn scoped_post(body: &str) -> Vec<u8> {
    format!(
        "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Authorization: Bearer test\r\nSession_id: example\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn skipped_requests_preserve_keepalive_and_sibling_history() -> Result<()> {
    let get = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let large = scoped_post(&format!(r#"{{"input":"{}"}}"#, "hello".repeat(1000)));
    let tiny = scoped_post("{}");
    let unprofitable = scoped_post(r#"{"input":"abcdefghijklmnopqrstuvwxyz0123456789"}"#);
    let reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    for sibling in [false, true] {
        let clients = History::default();
        let agents = History::default();
        let client = Exchange::new(clients.clone(), "localhost", 8317);
        let agent = Exchange::new(agents.clone(), "localhost", 8317);
        let other_client = Exchange::new(clients, "localhost", 8317);
        let other_agent = Exchange::new(agents, "localhost", 8317);
        for (request, tag, warm) in [
            (&get[..], PLAIN, false),
            (&large, HTTP, false),
            (&tiny, PLAIN, false),
            (&large, HTTP, true),
            (&unprofitable, PLAIN, false),
            (&large, HTTP, true),
        ] {
            let (sender, receiver) = if sibling && tag == PLAIN {
                (&other_client, &other_agent)
            } else {
                (&client, &agent)
            };
            let mut wire = Vec::new();
            let stats = encode(request, &mut wire, sender).await?;
            assert_eq!(wire[0], tag);
            assert_eq!(stats.deltas, u64::from(warm));
            assert_eq!(stats.upstream_bytes, request.len() as u64);
            assert_eq!(stats.framed_bytes, wire.len() as u64);
            if tag == PLAIN {
                assert_eq!(wire.len(), PLAIN_OVERHEAD + request.len() + 1);
                assert_eq!(stats.raw_bytes, stats.upstream_bytes);
            } else {
                assert_eq!(stats.raw_bytes, 0);
            }
            let mut output = Vec::new();
            decode(wire.as_slice(), &mut output, receiver).await?;
            assert!(output == request);
            receiver.observe(reply);
            sender.observe(reply);
        }
    }
    Ok(())
}

#[tokio::test]
async fn corrupt_or_misclassified_plain_record_never_dispatches() -> Result<()> {
    let (wire, _) = encode_bytes(&scoped_post("{}")).await?;
    assert_eq!(wire[0], PLAIN);
    for offset in 0..wire.len() - 1 {
        let mut invalid = wire.clone();
        invalid[offset] ^= 1;
        let mut output = Vec::new();
        assert!(
            decode(invalid.as_slice(), &mut output, &exchange())
                .await
                .is_err()
        );
        assert!(output.is_empty());
    }
    let mut invalid = wire;
    invalid[PLAIN_OVERHEAD] = b'X';
    let check = guard(
        &invalid[..PLAIN_GUARD],
        &invalid[PLAIN_OVERHEAD..invalid.len() - 1],
    );
    invalid[PLAIN_GUARD..PLAIN_OVERHEAD].copy_from_slice(&check.to_be_bytes());
    let mut output = Vec::new();
    assert!(
        decode(invalid.as_slice(), &mut output, &exchange())
            .await
            .is_err()
    );
    assert!(output.is_empty());
    Ok(())
}

#[tokio::test]
async fn cancelling_plain_write_leaves_only_the_dispatched_prefix() -> Result<()> {
    let request = scoped_post("{}");
    let (wire, _) = encode_bytes(&request).await?;
    let (mut writer, mut reader) = duplex(12);
    let state = exchange();
    let mut prefix = [0; 8];
    tokio::select! {
        result = decode(wire.as_slice(), &mut writer, &state) => panic!("unexpected completion: {result:?}"),
        result = reader.read_exact(&mut prefix) => { result?; }
    }
    drop(writer);
    let mut remaining = Vec::new();
    reader.read_to_end(&mut remaining).await?;
    assert_eq!(prefix, request[..8]);
    assert_eq!(remaining, request[8..12]);
    Ok(())
}

#[derive(Default)]
struct PartialWriter {
    output: Vec<u8>,
    crossed_boundary: bool,
}

impl AsyncWrite for PartialWriter {
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        parts: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut remaining = 73;
        for (index, part) in parts.iter().enumerate() {
            let n = remaining.min(part.len());
            self.crossed_boundary |= index > 0 && n > 0;
            self.output.extend_from_slice(&part[..n]);
            remaining -= n;
        }
        Poll::Ready(Ok(73 - remaining))
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.output.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn partial_vectored_dispatch_advances_across_head_and_body() -> Result<()> {
    let request = post();
    let (wire, _) = encode_bytes(&request).await?;
    let mut writer = PartialWriter::default();
    decode(wire.as_slice(), &mut writer, &exchange()).await?;
    assert!(writer.crossed_boundary);
    assert!(writer.output == request);
    Ok(())
}
