use std::future::ready;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use tokio::io::duplex;
use xxhash_rust::xxh64::xxh64;

use super::*;
use crate::delta::{History, response::Kind};

fn exchange() -> Exchange {
    Exchange::new(History::default(), "localhost", 8317, Version::V2)
}

fn v3(history: History) -> Exchange {
    Exchange::new(history, "localhost", 8317, Version::V3)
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
async fn small_request_bypasses_busy_large_workers() -> Result<()> {
    let _busy = CPU.acquire_many(2).await?;
    let request = scoped_post(&"x".repeat(8192));
    tokio::select! {
        biased;
        result = round_trip(&request) => assert_eq!(result?.independent, 1),
        () = ready(()) => panic!("small request queued behind large workers"),
    }
    Ok(())
}

#[tokio::test]
async fn cancelling_queued_encode_restores_previous_publication() -> Result<()> {
    let clients = History::default();
    let stream = || v3(clients.clone());
    let request = scoped_post(&"a".repeat(1024));
    let large = scoped_post(&"b".repeat(16 * 1024));
    let first = stream();
    let mut seed = Vec::new();
    assert_eq!(
        encode(request.as_slice(), &mut seed, &first)
            .await?
            .independent,
        1
    );
    assert_ne!(seed[3..11], [0; 8]);
    first.observe(SCOPE_REPLY);

    let mut cancelled = Vec::new();
    {
        let _busy = CPU.acquire_many(2).await?;
        let queued = stream();
        // In-memory input and output cannot stall. Check that the encoder
        // actually reserved this identity before parking on the CPU queue.
        let pending = encode(large.as_slice(), &mut cancelled, &queued);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        let mut sibling = Vec::new();
        let stats = encode(request.as_slice(), &mut sibling, &stream()).await?;
        assert_eq!(stats.independent, 1);
        assert_eq!(sibling[3..19], [0; 16]);
    }
    assert!(cancelled.is_empty());

    let mut next = Vec::new();
    assert_eq!(
        encode(request.as_slice(), &mut next, &stream())
            .await?
            .deltas,
        1
    );
    assert_eq!(next[11..19], seed[3..11]);
    let agents = History::default();
    let agent = v3(agents.clone());
    let mut output = Vec::new();
    decode(seed.as_slice(), &mut output, &agent).await?;
    assert!(output == request);
    agent.observe(SCOPE_REPLY);
    output.clear();
    decode(next.as_slice(), &mut output, &v3(agents)).await?;
    assert!(output == request);
    Ok(())
}

#[tokio::test]
async fn cancelling_running_compute_keeps_permit_until_worker_exits() -> Result<()> {
    static WORKERS: Semaphore = Semaphore::const_new(1);
    let (started, entered) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let pending = compute(&WORKERS, false, move || {
        started.send(()).expect("caller waiting for worker");
        wait.blocking_recv()?;
        Ok(())
    });
    tokio::select! {
        _ = pending => panic!("worker finished before release"),
        ready = entered => ready?,
    }
    assert_eq!(WORKERS.available_permits(), 0);
    release.send(()).expect("worker waiting for release");
    let _returned = WORKERS.acquire().await?;
    Ok(())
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
async fn masked_references_require_the_exact_previous_sequence_and_extent() -> Result<()> {
    let mut wire = literal_record()?;
    wire.pop();
    let mut head = [0; 8];
    head.copy_from_slice(&wire[COMPRESSED_OVERHEAD..COMPRESSED_OVERHEAD + 8]);
    let payload = &wire[COMPRESSED_OVERHEAD + 8..];
    let len = u32::try_from(payload.len())?;
    let mut repeat = Encoded {
        base: 1,
        keep: len,
        len,
        sum: xxh64(payload, 0),
        payload: Bytes::new(),
    };
    wire.extend_from_slice(&prefix(MASKED, 2, &head, &repeat)?);
    wire.extend_from_slice(&head);
    let valid_len = wire.len();
    // Every candidate has the correct checksum for the cached bytes. Neither
    // a stale reference nor an overlong keep silently truncated to fit is valid.
    for (seq, base, keep) in [(3, 1, len), (3, 0, len), (2, 2, len), (3, 2, len + 1)] {
        repeat.base = base;
        repeat.keep = keep;
        repeat.len = keep;
        wire.truncate(valid_len);
        wire.extend_from_slice(&prefix(MASKED, seq, &head, &repeat)?);
        wire.extend_from_slice(&head);
        wire.push(END);
        let mut output = Vec::new();
        assert!(
            decode(wire.as_slice(), &mut output, &pmd_agent(History::default()))
                .await
                .is_err()
        );
        assert_eq!(output.len(), 2 * (head.len() + upload::MIN_MASKED));
    }
    Ok(())
}

const PMD_GET: &[u8] = b"GET /socket HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n";
const PMD_REPLY: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n";

fn pmd_agent(history: History) -> Exchange {
    let agent = v3(history);
    agent.raw(PMD_GET);
    agent.observe(PMD_REPLY);
    assert!(agent.allows_masked());
    agent
}

async fn encode_pmd(frames: &[u8], history: History) -> Result<(Vec<u8>, Stats)> {
    let sender = v3(history);
    let (mut tx, rx) = duplex(PMD_GET.len().max(frames.len()));
    tx.write_all(PMD_GET).await?;
    let mut wire = Vec::new();
    let stats = {
        let upload = encode(rx, &mut wire, &sender);
        tokio::pin!(upload);
        tokio::select! {
            biased;
            _ = &mut upload => panic!("upload ended during upgrade"),
            () = ready(()) => {}
        }
        sender.observe(PMD_REPLY);
        tx.write_all(frames).await?;
        tx.shutdown().await?;
        upload.await?
    };
    assert_eq!(stats.upstream_bytes, (PMD_GET.len() + frames.len()) as u64);
    assert_eq!(stats.framed_bytes, wire.len() as u64);
    Ok((wire, stats))
}

// Keep one decoder alive across the requests and replies. The final records
// become readable only after the receiver observes the last reply.
async fn decode_after(
    agent: &Exchange,
    turns: &[(&[u8], &[u8])],
    tail: &[u8],
    output: &mut Vec<u8>,
) -> Result<()> {
    let capacity = turns.iter().map(|(wire, _)| wire.len()).max().unwrap_or(1);
    let (mut tx, rx) = duplex(capacity);
    let upload = decode(rx.chain(tail), output, agent);
    tokio::pin!(upload);
    for &(wire, reply) in turns {
        tx.write_all(wire).await?;
        tokio::select! {
            biased;
            result = &mut upload => panic!("upload ended before reply: {result:?}"),
            () = ready(()) => {}
        }
        agent.observe(reply);
    }
    tx.shutdown().await?;
    upload.await
}

async fn check_pmd(wire: &[u8], frames: &[u8], history: History) -> Result<()> {
    let mut output = Vec::new();
    let (get, records) = wire.split_at(RAW_OVERHEAD + PMD_GET.len());
    decode_after(&v3(history), &[(get, PMD_REPLY)], records, &mut output).await?;
    assert!(output.starts_with(PMD_GET) && &output[PMD_GET.len()..] == frames);
    Ok(())
}

#[tokio::test]
async fn masked_seed_and_reuse_bypass_busy_large_workers() -> Result<()> {
    let body = vec![0x37; upload::MIN_MASKED];
    let mut frames = Vec::new();
    frame(&mut frames, 0xc1, [1; 4], &body)?;
    frame(&mut frames, 0xc1, [2; 4], &body)?;
    let _busy = CPU.acquire_many(2).await?;
    let round_trip = async {
        let (wire, stats) = encode_pmd(&frames, History::default()).await?;
        assert_eq!(stats.masked_seeds, 1);
        assert_eq!(stats.masked_reused_bytes, body.len() as u64);
        check_pmd(&wire, &frames, History::default()).await
    };
    tokio::select! {
        biased;
        result = round_trip => result,
        () = ready(()) => panic!("masked record queued behind large workers"),
    }
}

// Stored DEFLATE blocks followed by a sync flush with the four-byte tail
// removed, as in permessage-deflate. Appending a block preserves the prefix.
fn stored_blocks(text: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for block in text.chunks(32 * 1024) {
        let len = u16::try_from(block.len())?;
        body.push(0);
        body.put_u16_le(len);
        body.put_u16_le(!len);
        body.extend_from_slice(block);
    }
    body.push(0);
    Ok(body)
}

#[tokio::test]
async fn pmd_seed_cost_and_remasked_suffix_savings_are_socket_local() -> Result<()> {
    let clients = History::default();
    let agents = History::default();
    let mut text = b"context ".repeat(8192);
    let seed = stored_blocks(&text)?;
    text.extend_from_slice(b"one more turn");
    let follow = stored_blocks(&text)?;
    let mut frames = Vec::new();
    frame(&mut frames, 0xc1, [1, 2, 3, 4], &seed)?;
    let boundary = frames.len();
    frame(&mut frames, 0xc1, [9, 8, 7, 6], &follow)?;
    let (wire, stats) = encode_pmd(&frames, clients.clone()).await?;
    let first = &wire[RAW_OVERHEAD + PMD_GET.len()..];
    assert_eq!(first[0], MASKED);
    let first_len = COMPRESSED_OVERHEAD + boundary;
    assert!(first[COMPRESSED_OVERHEAD + 14..first_len] == seed);
    let second = &first[first_len..];
    assert_eq!(second[0], MASKED);
    assert_eq!(
        second.len(),
        COMPRESSED_OVERHEAD + frames.len() - boundary - seed.len() + 1
    );
    assert!(second[COMPRESSED_OVERHEAD + 14..second.len() - 1] == follow[seed.len()..]);
    assert_eq!(stats.masked_seeds, 1);
    assert_eq!(stats.masked_reused_bytes, seed.len() as u64);
    check_pmd(&wire, &frames, agents.clone()).await?;

    // Same connection pool, different TCP stream: neither end inherits a base.
    let mut output = Vec::new();
    assert!(
        decode(second, &mut output, &pmd_agent(agents.clone()))
            .await
            .is_err()
    );
    assert!(output.is_empty());
    let (fresh, stats) = encode_pmd(&frames[boundary..], clients).await?;
    assert_eq!(stats.masked_seeds, 1);
    assert_eq!(stats.masked_reused_bytes, 0);
    check_pmd(&fresh, &frames[boundary..], agents).await
}

#[tokio::test]
async fn masked_shrink_and_reseed_survive_controls_and_independent_ws_history() -> Result<()> {
    let mut frames = Vec::new();
    let first = vec![0x32; upload::MAX_MASKED];
    let shrink = &first[..upload::MIN_MASKED];
    let unrelated = vec![0x87; upload::MIN_MASKED + 1];
    let text = b"message ".repeat(1024);
    frame(&mut frames, 0xc1, [1; 4], &first)?;
    frame(&mut frames, 0x81, [2; 4], &text)?;
    frame(&mut frames, 0x89, [3; 4], b"ping")?;
    frame(&mut frames, 0xc1, [4; 4], b"tiny")?;
    frame(&mut frames, 0xc1, [5; 4], shrink)?;
    frame(&mut frames, 0xc1, [6; 4], &unrelated)?;
    frame(&mut frames, 0x81, [7; 4], &text)?;
    frame(&mut frames, 0xc1, [8; 4], &unrelated)?;
    let (wire, stats) = encode_pmd(&frames, History::default()).await?;
    assert_eq!(stats.masked_seeds, 2);
    assert_eq!(
        stats.masked_reused_bytes,
        (shrink.len() + unrelated.len()) as u64
    );
    assert_eq!((stats.independent, stats.deltas), (1, 1));
    assert_eq!(stats.raw_bytes, (PMD_GET.len() + 2 * (6 + 4)) as u64);
    check_pmd(&wire, &frames, History::default()).await
}

fn literal_record() -> Result<Vec<u8>> {
    let payload = Bytes::from(vec![0x37; upload::MIN_MASKED]);
    let mut head = vec![0xc1, 0xfe];
    head.put_u16(u16::try_from(payload.len())?);
    head.extend_from_slice(&[1, 2, 3, 4]);
    let encoded = Encoded {
        base: 0,
        keep: 0,
        len: u32::try_from(payload.len())?,
        sum: xxh64(&payload, 0),
        payload,
    };
    let mut wire = prefix(MASKED, 1, &head, &encoded)?.to_vec();
    wire.extend_from_slice(&head);
    wire.extend_from_slice(&encoded.payload);
    wire.push(END);
    Ok(wire)
}

#[tokio::test]
async fn masked_record_requires_confirmed_pmd_without_client_context() -> Result<()> {
    let valid = literal_record()?;
    let mut output = Vec::new();
    let v2 = exchange();
    v2.raw(PMD_GET);
    v2.observe(PMD_REPLY);
    for agent in [v2, v3(History::default())] {
        assert!(decode(valid.as_slice(), &mut output, &agent).await.is_err());
    }

    let head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    // A coalesced byte distinguishes a successful upgrade from a rejected one.
    let plain = format!("{head}\r\nx");
    let takeover = format!("{head}Sec-WebSocket-Extensions: permessage-deflate\r\n\r\nx");
    let unsupported = format!("{head}Sec-WebSocket-Extensions: unknown\r\n\r\nx");
    for (reply, kind) in [
        (&[][..], Kind::Raw),
        (&PMD_REPLY[..PMD_REPLY.len() - 1], Kind::Raw),
        (plain.as_bytes(), Kind::Ws),
        (takeover.as_bytes(), Kind::Pmd),
        (unsupported.as_bytes(), Kind::Raw),
    ] {
        let agent = v3(History::default());
        agent.raw(PMD_GET);
        assert_eq!(agent.observe(reply).kind, kind);
        assert!(decode(valid.as_slice(), &mut output, &agent).await.is_err());
    }
    assert!(output.is_empty());
    Ok(())
}

async fn raw_records(parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    let mut stats = Stats::default();
    for part in parts {
        write_raw(&mut wire, &mut stats, &[], part).await?;
    }
    Ok(wire)
}

#[tokio::test]
async fn only_an_upgrade_at_an_exact_streamed_post_boundary_allows_masked() -> Result<()> {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        PMD_GET.len() + 1
    );
    // Even when the response completes early, the remaining body is opaque.
    let request = raw_records(&[head.as_bytes(), b"x"]).await?;
    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
    let overrun = [PMD_GET, b"!"].concat();
    let valid = literal_record()?;
    for (parts, allowed) in [
        (&[PMD_GET][..], false),
        (&[PMD_GET, PMD_GET][..], true),
        (&[overrun.as_slice(), PMD_GET][..], false),
        (&[PMD_GET, b"opaque", PMD_GET][..], false),
    ] {
        let records = raw_records(parts).await?;
        let mut output = Vec::new();
        let agent = v3(History::default());
        let result = decode_after(
            &agent,
            &[(&request, reply), (&records, PMD_REPLY)],
            &valid,
            &mut output,
        )
        .await;
        let mut expected = [head.as_bytes(), b"x"].concat();
        for part in parts {
            expected.extend_from_slice(part);
        }
        if allowed {
            result?;
            let payload = &valid[COMPRESSED_OVERHEAD + 8..valid.len() - 1];
            frame(&mut expected, 0xc1, [1, 2, 3, 4], payload)?;
        } else {
            assert!(result.is_err());
        }
        assert!(output == expected);
    }
    Ok(())
}

#[tokio::test]
async fn corrupt_masked_record_never_dispatches_even_a_header() -> Result<()> {
    let valid = literal_record()?;
    let mut output = Vec::new();
    let state = pmd_agent(History::default());
    let start = COMPRESSED_OVERHEAD;
    for (offset, change, reseal) in [
        (start + 4, 1, false),   // changed mask, stale guard
        (start + 8, 1, false),   // changed payload
        (start, 0x40, true),     // ordinary text frame
        (start, 1, true),        // continuation
        (start + 1, 0x80, true), // missing mask bit
        (start + 3, 1, true),    // inconsistent frame length
        (27, 1, true),           // altered checksum
    ] {
        let mut invalid = valid.clone();
        invalid[offset] ^= change;
        if reseal {
            let check = guard(&invalid[..GUARD_OFFSET], &invalid[start..start + 8]);
            invalid[GUARD_OFFSET..start].copy_from_slice(&check.to_be_bytes());
        }
        assert!(
            decode(invalid.as_slice(), &mut output, &state)
                .await
                .is_err()
        );
    }
    assert!(
        decode(&valid[..valid.len() - 2], &mut output, &state)
            .await
            .is_err()
    );
    assert!(output.is_empty());
    Ok(())
}

#[tokio::test]
async fn masked_metadata_rejected_before_reading_the_frame() -> Result<()> {
    let min = u32::try_from(upload::MIN_MASKED)?;
    let max = u32::try_from(upload::MAX_MASKED)?;
    let state = pmd_agent(History::default());
    for (head_len, seq, base, keep, len, payload_len) in [
        (6, 1, 0, 0, min, min),
        (14, 1, 0, 0, min, min),
        (8, 1, 0, 0, max, max),
        (8, 1, 0, 0, min - 1, min - 1),
        (14, 1, 0, 0, max + 1, max + 1),
        (8, 0, 0, 0, min, min),
        (8, 2, 0, 0, min, min),
        (8, 1, 1, 0, min, min),
        (8, 1, 0, 1, min, min - 1),
        (8, 1, 1, 1, min, min - 1),
        (8, 1, 1, min + 1, min, 0),
        (8, 1, 0, 0, min, min - 1),
        (8, 1, 0, 0, min, u32::MAX),
    ] {
        let mut header = vec![MASKED];
        header.put_u16(head_len);
        header.put_u64(seq);
        header.put_u64(base);
        header.put_u32(keep);
        header.put_u32(len);
        header.put_u64(0);
        header.put_u32(payload_len);
        header.put_u64(0);
        reject_before_payload(&header, &state).await?;
    }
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

fn refresh_http_guard(wire: &mut [u8]) {
    let head_len = usize::from(u16::from_be_bytes([wire[1], wire[2]]));
    let head = &wire[COMPRESSED_OVERHEAD..][..head_len];
    let check = guard(&wire[..GUARD_OFFSET], head);
    wire[GUARD_OFFSET..COMPRESSED_OVERHEAD].copy_from_slice(&check.to_be_bytes());
}

#[tokio::test]
async fn missing_anchor_and_corruption_never_dispatch_or_replay() -> Result<()> {
    let request = post();
    let (wire, _) = encode_bytes(&request).await?;
    let mut missing = wire.clone();
    missing[3..11].copy_from_slice(&9_u64.to_be_bytes());
    missing[11..19].copy_from_slice(&1_u64.to_be_bytes());
    let head_len = usize::from(u16::from_be_bytes([wire[1], wire[2]]));
    refresh_http_guard(&mut missing);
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

async fn reject_before_payload(header: &[u8], state: &Exchange) -> Result<()> {
    let (mut tx, rx) = duplex(header.len());
    tx.write_all(header).await?;
    let mut output = Vec::new();
    tokio::select! {
        biased;
        result = decode(rx, &mut output, state) => assert!(result.is_err()),
        () = ready(()) => panic!("waited for an invalid payload"),
    }
    assert!(output.is_empty());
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
        reject_before_payload(&invalid, &exchange()).await?;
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

const SCOPE_REPLY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

async fn scope_records(request: &[u8], version: Version) -> Result<(Vec<u8>, Vec<u8>)> {
    let clients = History::default();
    let stream = || Exchange::new(clients.clone(), "localhost", 8317, version);
    let first = stream();
    let mut seed = Vec::new();
    let mut reuse = Vec::new();
    assert_eq!(encode(request, &mut seed, &first).await?.independent, 1);
    first.observe(SCOPE_REPLY);
    assert_eq!(encode(request, &mut reuse, &stream()).await?.deltas, 1);
    assert_eq!(seed[0], HTTP);
    assert_eq!(reuse[0], HTTP);
    assert_ne!(seed[3..11], [0; 8]);
    assert_eq!(reuse[11..19], seed[3..11]);
    Ok((seed, reuse))
}

#[tokio::test]
async fn http_scope_rejects_mismatched_reuse_before_dispatch_or_claim() -> Result<()> {
    let body = format!(r#"{{"input":"{}"}}"#, "hello".repeat(256));
    let request = String::from_utf8(scoped_post(&body))?;
    let mut failures = Vec::new();
    for version in [Version::V2, Version::V3] {
        let (seed, honest) = scope_records(request.as_bytes(), version).await?;
        assert_eq!(honest[19..23], u32::try_from(body.len())?.to_be_bytes());
        for (from, to) in [
            ("Session_id: example", "Session_id: other"),
            ("Bearer test", "Bearer other"),
            ("Host: localhost", "Host: other.test"),
            ("/v1/responses", "/v1/messages"),
        ] {
            // An independent sender produces a valid H with the same seq, base,
            // keep and body metadata, but a different HTTP head and valid guard.
            let changed = request.replace(from, to);
            let (_, foreign) = scope_records(changed.as_bytes(), version).await?;
            assert_eq!(foreign[3..GUARD_OFFSET], honest[3..GUARD_OFFSET]);

            let agents = History::default();
            let stream = || Exchange::new(agents.clone(), "localhost", 8317, version);
            let first = stream();
            let mut output = Vec::new();
            decode(seed.as_slice(), &mut output, &first).await?;
            assert!(output == request.as_bytes());
            first.observe(SCOPE_REPLY);

            output.clear();
            let rejected = decode(foreign.as_slice(), &mut output, &stream()).await;
            let written = output.len();
            output.clear();
            // The rejected record must not spend the generation or its base.
            let accepted = decode(honest.as_slice(), &mut output, &stream()).await;
            let exact = output == request.as_bytes();
            if rejected.is_ok() || written != 0 || accepted.is_err() || !exact {
                failures.push(format!(
                    "{version:?} {from}: foreign {rejected:?}, wrote {written} bytes; \
                     honest {accepted:?}, exact={exact}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[tokio::test]
async fn http_scope_rejects_unscoped_generations_and_untracked_reuse() -> Result<()> {
    let request = String::from_utf8(scoped_post(&"x".repeat(1024)))?;
    for version in [Version::V2, Version::V3] {
        let (seed, honest) = scope_records(request.as_bytes(), version).await?;
        let agents = History::default();
        let stream = || Exchange::new(agents.clone(), "localhost", 8317, version);
        let mut output = Vec::new();
        for field in ["Session_id: example\r\n", "Authorization: Bearer test\r\n"] {
            let unscoped = request.replace(field, "");
            let sender = Exchange::new(History::default(), "localhost", 8317, version);
            let mut wire = Vec::new();
            encode(unscoped.as_bytes(), &mut wire, &sender).await?;
            assert_eq!(wire[0], HTTP);
            assert_eq!(wire[3..19], [0; 16]);
            // A well-formed independent H cannot claim a generation without
            // both identity fields, even with the guard recomputed.
            wire[3..11].copy_from_slice(&seed[3..11]);
            refresh_http_guard(&mut wire);
            assert!(
                decode(wire.as_slice(), &mut output, &stream())
                    .await
                    .is_err()
            );
            assert!(output.is_empty());
        }

        // Even a correctly scoped delta cannot use an unpublished base.
        assert!(
            decode(honest.as_slice(), &mut output, &stream())
                .await
                .is_err()
        );
        assert!(output.is_empty());
        let first = stream();
        decode(seed.as_slice(), &mut output, &first).await?;
        assert!(output == request.as_bytes());
        first.observe(SCOPE_REPLY);
        output.clear();

        let mut untracked = honest.clone();
        untracked[3..11].fill(0);
        refresh_http_guard(&mut untracked);
        assert!(
            decode(untracked.as_slice(), &mut output, &stream())
                .await
                .is_err()
        );
        assert!(output.is_empty());
        decode(honest.as_slice(), &mut output, &stream()).await?;
        assert!(output == request.as_bytes());
    }
    Ok(())
}

#[tokio::test]
async fn http_scope_allows_untracked_independent_requests() -> Result<()> {
    let request = post();
    for version in [Version::V2, Version::V3] {
        let stream = || Exchange::new(History::default(), "localhost", 8317, version);
        let mut wire = Vec::new();
        let stats = encode(request.as_slice(), &mut wire, &stream()).await?;
        assert_eq!(stats.independent, 1);
        assert_eq!(wire[0], HTTP);
        assert_eq!(wire[3..19], [0; 16]); // seq = base = 0
        let mut output = Vec::new();
        decode(wire.as_slice(), &mut output, &stream()).await?;
        assert!(output == request);
    }
    Ok(())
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
        let client = Exchange::new(clients.clone(), "localhost", 8317, Version::V2);
        let agent = Exchange::new(agents.clone(), "localhost", 8317, Version::V2);
        let other_client = Exchange::new(clients, "localhost", 8317, Version::V2);
        let other_agent = Exchange::new(agents, "localhost", 8317, Version::V2);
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
