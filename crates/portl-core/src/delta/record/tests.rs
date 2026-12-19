use std::future::ready;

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
        Ok::<_, std::io::Error>(prefix)
    };
    let send = async move { decode(wire.as_slice(), &mut writer, &state).await };
    let (result, received) = tokio::join!(send, receive);
    assert!(result.is_err());
    assert!(received? == request[..128]);
    Ok(())
}
