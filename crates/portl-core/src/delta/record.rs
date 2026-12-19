//! Upload only. Integers are big-endian. `R` carries a u32 length and raw bytes.
//! `H` and `W` carry `head_len:u16, seq:u64, base:u64, keep:u32, len:u32,
//! sum:u64, payload_len:u32, guard:u64`, then the original head and zstd payload.
//! The guard covers the tag, fields before it and head; the codec checks the
//! reconstructed body. QUIC authenticates the stream. A zero tag precedes FIN.

use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use xxhash_rust::xxh64::Xxh64;

use super::codec::{self, Anchor, Encoded};
use super::history::Exchange;
use super::upload::{self, Upload, UploadReader};
use super::{MAX_BODY, MAX_HEAD, Stats};

const END: u8 = 0;
const RAW: u8 = b'R';
const HTTP: u8 = b'H';
const WS: u8 = b'W';
const MAX_RAW: usize = 64 * 1024;
pub(super) const RAW_OVERHEAD: usize = 5;
pub(super) const COMPRESSED_OVERHEAD: usize = 47;
const GUARD_OFFSET: usize = COMPRESSED_OVERHEAD - 8;

// A tiny delta can still require a full dictionary or a large decode window.
// Acquire only after all input is in memory. Cancellation of the async caller
// must not release the permit while the blocking worker is still running.
async fn compute<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static CPU: Semaphore = Semaphore::const_new(2);
    let permit = CPU.acquire().await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .context("delta worker stopped")?
}

fn guard(fields: &[u8], head: &[u8]) -> u64 {
    let mut hash = Xxh64::new(0);
    hash.update(fields);
    hash.update(head);
    hash.digest()
}

fn prefix(tag: u8, seq: u64, head: &[u8], encoded: &Encoded) -> Result<[u8; COMPRESSED_OVERHEAD]> {
    let mut bytes = [0; COMPRESSED_OVERHEAD];
    let mut fields = &mut bytes[..];
    fields.put_u8(tag);
    fields.put_u16(u16::try_from(head.len())?);
    fields.put_u64(seq);
    fields.put_u64(encoded.base);
    fields.put_u32(encoded.keep);
    fields.put_u32(encoded.len);
    fields.put_u64(encoded.sum);
    fields.put_u32(u32::try_from(encoded.payload.len())?);
    let check = guard(&bytes[..GUARD_OFFSET], head);
    bytes[GUARD_OFFSET..].copy_from_slice(&check.to_be_bytes());
    Ok(bytes)
}

fn next_ws(previous: Option<&Anchor>) -> Result<u64> {
    previous
        .map_or(0, |anchor| anchor.seq)
        .checked_add(1)
        .context("WebSocket sequence exhausted")
}

fn ws_anchor(seq: u64, body: Bytes) -> Anchor {
    Anchor {
        seq,
        body,
        reply: Bytes::new(),
    }
}

fn wire_body(ws_head: Option<&[u8]>, body: Bytes) -> Result<Bytes> {
    let Some(head) = ws_head else {
        return Ok(body);
    };
    let mut masked = BytesMut::from(body);
    upload::mask(head, &mut masked)?;
    Ok(masked.freeze())
}

async fn prepare(
    ws_head: Option<Bytes>,
    body: Bytes,
    anchor: Option<Anchor>,
) -> Result<(Bytes, Option<Encoded>)> {
    if body.len() <= COMPRESSED_OVERHEAD {
        return Ok((wire_body(ws_head.as_deref(), body)?, None));
    }
    compute(move || {
        let encoded = codec::encode(&body, anchor.as_ref())?;
        // The original head is present either way. Even with framing, never
        // expand a compressed request beyond its original TCP byte count.
        if COMPRESSED_OVERHEAD + encoded.payload.len() < body.len() {
            Ok((body, Some(encoded)))
        } else {
            Ok((wire_body(ws_head.as_deref(), body)?, None))
        }
    })
    .await
}

async fn write_raw<W: AsyncWrite + Unpin>(
    writer: &mut W,
    exchange: &Exchange,
    stats: &mut Stats,
    mut head: &[u8],
    mut body: &[u8],
) -> Result<()> {
    exchange.bypass();
    while !head.is_empty() || !body.is_empty() {
        let (part, rest) = body.split_at(body.len().min(MAX_RAW - head.len()));
        let len = head.len() + part.len();
        let mut header = [RAW; RAW_OVERHEAD];
        header[1..].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        let mut record = Buf::chain(header.as_slice(), head).chain(part);
        writer.write_all_buf(&mut record).await?;
        stats.upstream_bytes += len as u64;
        stats.raw_bytes += len as u64;
        stats.framed_bytes += (RAW_OVERHEAD + len) as u64;
        head = &[];
        body = rest;
    }
    Ok(())
}

pub(super) async fn encode<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<Stats> {
    let mut reader = UploadReader::new(reader);
    let mut stats = Stats::default();
    let mut ws = None;
    while let Some(upload) = reader.next().await? {
        tokio::task::consume_budget().await;
        let (tag, head, body, seq, anchor) = match upload {
            Upload::Raw(bytes) => {
                write_raw(writer, exchange, &mut stats, &[], &bytes).await?;
                continue;
            }
            Upload::Http { head, body, scope } => {
                let (seq, anchor) = exchange.reserve(scope);
                (HTTP, head, body, seq, anchor)
            }
            Upload::Ws { head, body } => (WS, head, body, next_ws(ws.as_ref())?, ws.clone()),
        };
        let body_bytes = body.len();
        let before = stats.framed_bytes;
        let start = Instant::now();
        let ws_head = (tag == WS).then(|| head.clone());
        let (body, encoded) = prepare(ws_head, body, anchor).await?;
        let encode_us = start.elapsed().as_micros();
        let mode = if let Some(encoded) = encoded {
            let header = prefix(tag, seq, &head, &encoded)?;
            if tag == HTTP {
                exchange.begin(seq, body);
            } else {
                ws = Some(ws_anchor(seq, body));
            }
            let framed = COMPRESSED_OVERHEAD + head.len() + encoded.payload.len();
            let mut record = Buf::chain(header.as_slice(), head.as_ref()).chain(encoded.payload);
            writer.write_all_buf(&mut record).await?;
            stats.upstream_bytes += (head.len() + body_bytes) as u64;
            stats.framed_bytes += framed as u64;
            if encoded.base == 0 {
                stats.independent += 1;
                "independent"
            } else {
                stats.deltas += 1;
                "delta"
            }
        } else {
            write_raw(writer, exchange, &mut stats, &head, &body).await?;
            "raw"
        };
        tracing::info!(
            target: "portl_delta",
            event = "portl.delta.upload",
            protocol = if tag == HTTP { "http" } else { "ws" },
            mode,
            head_bytes = head.len(),
            body_bytes,
            framed_bytes = stats.framed_bytes - before,
            encode_us,
        );
    }
    writer.write_u8(END).await?;
    stats.framed_bytes += 1;
    Ok(stats)
}

// Lengths are checked at the call sites. Read into spare capacity without
// zero-filling the buffer or consuming a byte of the following record.
async fn read_part<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    len: usize,
) -> Result<()> {
    buf.clear();
    buf.reserve(len);
    let mut dst = buf.limit(len);
    while dst.has_remaining_mut() {
        ensure!(
            reader.read_buf(&mut dst).await? != 0,
            "truncated delta record"
        );
    }
    Ok(())
}

async fn read_compressed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    tag: u8,
    reader: &mut R,
    writer: &mut W,
    exchange: &Exchange,
    ws: &mut Option<Anchor>,
) -> Result<()> {
    let mut bytes = [0; COMPRESSED_OVERHEAD];
    bytes[0] = tag;
    reader.read_exact(&mut bytes[1..]).await?;
    let mut fields = &bytes[1..];
    let head_len = usize::from(fields.get_u16());
    let seq = fields.get_u64();
    let base = fields.get_u64();
    let keep = fields.get_u32();
    let len = fields.get_u32();
    let sum = fields.get_u64();
    let payload_len = fields.get_u32() as usize;
    let check = fields.get_u64();
    ensure!(
        (1..=MAX_HEAD).contains(&head_len)
            && (tag == HTTP || matches!(head_len, 6 | 8 | 14))
            && len as usize <= MAX_BODY
            && payload_len > 0
            && payload_len < (len as usize).saturating_sub(COMPRESSED_OVERHEAD),
        "invalid compressed record lengths"
    );
    let mut head = BytesMut::new();
    read_part(reader, &mut head, head_len).await?;
    let head = head.freeze();
    ensure!(
        guard(&bytes[..GUARD_OFFSET], &head) == check,
        "invalid delta header"
    );
    if tag == HTTP {
        ensure!(upload::valid_http(&head, len as usize), "invalid HTTP head");
    } else {
        ensure!(
            seq == next_ws(ws.as_ref())?,
            "unexpected WebSocket sequence"
        );
    }
    let mut payload = BytesMut::new();
    read_part(reader, &mut payload, payload_len).await?;
    let encoded = Encoded {
        base,
        keep,
        len,
        sum,
        payload: payload.freeze(),
    };
    let anchor = if tag == HTTP {
        exchange.lookup(seq, base)?
    } else {
        ws.clone()
    };
    let ws_head = (tag == WS).then(|| head.clone());
    let (body, wire) = compute(move || {
        let body = codec::decode(&encoded, anchor.as_ref())?;
        let wire = wire_body(ws_head.as_deref(), body.clone())?;
        Ok((body, wire))
    })
    .await?;
    // Nothing, including the original header, is dispatched until the entire
    // request and its mask have been checked. Never retry a partial write.
    if tag == HTTP {
        exchange.begin(seq, body);
    } else {
        *ws = Some(ws_anchor(seq, body));
    }
    writer.write_all_buf(&mut Buf::chain(head, wire)).await?;
    Ok(())
}

pub(super) async fn decode<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<()> {
    let mut raw = BytesMut::new();
    let mut ws = None;
    loop {
        tokio::task::consume_budget().await;
        match reader.read_u8().await? {
            END => {
                ensure!(reader.read(&mut [0]).await? == 0, "data after delta end");
                return Ok(());
            }
            RAW => {
                let len = reader.read_u32().await? as usize;
                ensure!((1..=MAX_RAW).contains(&len), "invalid raw record length");
                read_part(&mut reader, &mut raw, len).await?;
                exchange.bypass();
                writer.write_all(&raw).await?;
            }
            tag @ (HTTP | WS) => {
                read_compressed(tag, &mut reader, writer, exchange, &mut ws).await?;
            }
            _ => bail!("unknown delta record"),
        }
    }
}

#[cfg(test)]
mod tests;
