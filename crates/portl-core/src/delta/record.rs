//! Upload only. Integers are big-endian. `R` carries a u32 length and raw bytes.
//! `P` carries `head_len:u16, body_len:u32, guard:u64`, then plain HTTP
//! head and body. Its guard covers every byte except the guard itself.
//! `H` and `W` carry `head_len:u16, seq:u64, base:u64, keep:u32, len:u32,
//! sum:u64, payload_len:u32, guard:u64`, then the original head and zstd payload.
//! V3 `M` uses the same fields with a literal, possibly empty suffix of an
//! unmasked, still-deflated WebSocket payload. Its sequence is separate from `W`.
//! The guard covers the tag, fields before it and head; the body checksum covers
//! the reconstructed bytes. QUIC authenticates the stream. A zero tag precedes FIN.

use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use xxhash_rust::xxh64::Xxh64;

use super::codec::{self, Anchor, Encoded};
use super::history::Exchange;
use super::upload::{self, Upload, UploadReader};
use super::{MAX_BODY, MAX_HEAD, Stats, Version};

mod masked;

const END: u8 = 0;
const RAW: u8 = b'R';
const PLAIN: u8 = b'P';
const HTTP: u8 = b'H';
const WS: u8 = b'W';
const MASKED: u8 = b'M';
const MAX_RAW: usize = 64 * 1024;
pub(super) const RAW_OVERHEAD: usize = 5;
pub(super) const PLAIN_OVERHEAD: usize = 15;
const PLAIN_GUARD: usize = PLAIN_OVERHEAD - 8;
pub(super) const COMPRESSED_OVERHEAD: usize = 47;
const GUARD_OFFSET: usize = COMPRESSED_OVERHEAD - 8;
static CPU: Semaphore = Semaphore::const_new(2);

#[derive(Default)]
struct Timing {
    queue_us: u128,
    work_us: u128,
}

fn small_work(body: usize, anchor: Option<&Anchor>) -> bool {
    // Bound the larger side of the transform plus the full possible dictionary.
    body + anchor.map_or(0, |a| a.body.len() + a.reply.len()) <= 8 * 1024
}

// A tiny delta can still require a full dictionary or a large decode window.
// Acquire only after all input is in memory. Cancellation of the async caller
// must not release the permit while the blocking worker is still running.
async fn compute<T: Send + 'static>(
    cpu: &'static Semaphore,
    inline: bool,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<(T, Timing)> {
    let queued = Instant::now();
    let run = move || {
        let start = Instant::now();
        let result = work()?;
        let timing = Timing {
            queue_us: start.duration_since(queued).as_micros(),
            work_us: start.elapsed().as_micros(),
        };
        Ok((result, timing))
    };
    if inline {
        return run();
    }
    let permit = cpu.acquire().await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        run()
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
) -> Result<((Bytes, Option<Encoded>), Timing)> {
    if body.len() <= COMPRESSED_OVERHEAD {
        return Ok((
            (wire_body(ws_head.as_deref(), body)?, None),
            Timing::default(),
        ));
    }
    compute(&CPU, small_work(body.len(), anchor.as_ref()), move || {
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

// Only a complete POST head in its own R preserves a request boundary. Once
// the stream goes opaque (including an upgrade), never search it for HTTP.
enum RawState {
    Boundary,
    Body(u64),
    Opaque,
}

impl RawState {
    fn observe(&mut self, exchange: &Exchange, bytes: &[u8], on_opaque: impl FnOnce()) {
        *self = match *self {
            Self::Boundary => {
                if exchange.version == Version::V3
                    && let Some(len) = upload::streamed_post_len(bytes)
                {
                    exchange.plain(false);
                    Self::Body(len)
                } else {
                    on_opaque();
                    Self::Opaque
                }
            }
            Self::Body(left) => match left.checked_sub(bytes.len() as u64) {
                Some(0) => Self::Boundary,
                Some(remaining) => Self::Body(remaining),
                None => {
                    exchange.bypass();
                    Self::Opaque
                }
            },
            Self::Opaque => return,
        };
    }
}

async fn write_raw<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stats: &mut Stats,
    mut head: &[u8],
    mut body: &[u8],
) -> Result<()> {
    while !head.is_empty() || !body.is_empty() {
        let (part, rest) = body.split_at(body.len().min(MAX_RAW - head.len()));
        let len = head.len() + part.len();
        let mut header = [RAW; RAW_OVERHEAD];
        header[1..].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        let mut record = Buf::chain(header.as_slice(), head).chain(part);
        stats.upstream_bytes += len as u64;
        stats.raw_bytes += len as u64;
        stats.framed_bytes += (RAW_OVERHEAD + len) as u64;
        writer.write_all_buf(&mut record).await?;
        head = &[];
        body = rest;
    }
    Ok(())
}

async fn write_plain<W: AsyncWrite + Unpin>(
    writer: &mut W,
    exchange: &Exchange,
    stats: &mut Stats,
    head: &[u8],
    body: &[u8],
) -> Result<()> {
    let mut header = [PLAIN; PLAIN_OVERHEAD];
    let mut fields = &mut header[1..];
    fields.put_u16(u16::try_from(head.len())?);
    fields.put_u32(u32::try_from(body.len())?);
    let mut hash = Xxh64::new(0);
    hash.update(&header[..PLAIN_GUARD]);
    hash.update(head);
    hash.update(body);
    header[PLAIN_GUARD..].copy_from_slice(&hash.digest().to_be_bytes());

    exchange.plain(head.starts_with(b"HEAD "));
    let len = (head.len() + body.len()) as u64;
    stats.upstream_bytes += len;
    stats.raw_bytes += len;
    stats.framed_bytes += PLAIN_OVERHEAD as u64 + len;
    let mut record = Buf::chain(header.as_slice(), head).chain(body);
    writer.write_all_buf(&mut record).await?;
    Ok(())
}

// Count attempted records before awaiting the writer: cancellation can leave
// any prefix on the transport, not necessarily a complete record.
#[derive(Default)]
struct Attempts {
    stats: Stats,
    finished: bool,
}

impl Drop for Attempts {
    fn drop(&mut self) {
        if !self.finished {
            tracing::info!(
                target: "portl_delta",
                event = "portl.delta.upload_interrupted",
                attempted_bytes = self.stats.upstream_bytes,
                attempted_framed_bytes = self.stats.framed_bytes,
                attempted_raw_bytes = self.stats.raw_bytes,
                independent = self.stats.independent,
                deltas = self.stats.deltas,
                masked_seeds = self.stats.masked_seeds,
                masked_reused_bytes = self.stats.masked_reused_bytes,
            );
        }
    }
}

pub(super) async fn encode<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<Stats> {
    let mut reader = UploadReader::new(reader)
        .with_version(exchange.version)
        .with_upgrade(exchange.upgrade.clone());
    let mut attempts = Attempts::default();
    let stats = &mut attempts.stats;
    let mut raw_state = RawState::Boundary;
    let mut ws = None;
    let mut pmd = None;
    while let Some(upload) = reader.next().await? {
        tokio::task::consume_budget().await;
        let (tag, head, body, seq, anchor) = match upload {
            Upload::Raw(bytes) => {
                raw_state.observe(exchange, &bytes, || exchange.bypass());
                write_raw(writer, stats, &[], &bytes).await?;
                continue;
            }
            Upload::Masked { head, body } => {
                masked::write(writer, stats, &mut pmd, &head, body).await?;
                continue;
            }
            Upload::PlainHttp { head } => {
                write_plain(writer, exchange, stats, &head, &[]).await?;
                continue;
            }
            Upload::Http { head, body, .. } if body.len() <= COMPRESSED_OVERHEAD => {
                write_plain(writer, exchange, stats, &head, &body).await?;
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
        let ws_head = (tag == WS).then(|| head.clone());
        let ((body, encoded), timing) = prepare(ws_head, body, anchor).await?;
        let mode = if let Some(encoded) = encoded {
            let header = prefix(tag, seq, &head, &encoded)?;
            if tag == HTTP {
                exchange.begin(seq, body);
            } else {
                ws = Some(ws_anchor(seq, body));
            }
            let framed = COMPRESSED_OVERHEAD + head.len() + encoded.payload.len();
            let mut record = Buf::chain(header.as_slice(), head.as_ref()).chain(encoded.payload);
            stats.upstream_bytes += (head.len() + body_bytes) as u64;
            stats.framed_bytes += framed as u64;
            let mode = if encoded.base == 0 {
                stats.independent += 1;
                "independent"
            } else {
                stats.deltas += 1;
                "delta"
            };
            writer.write_all_buf(&mut record).await?;
            mode
        } else if tag == HTTP {
            write_plain(writer, exchange, stats, &head, &body).await?;
            "plain"
        } else {
            write_raw(writer, stats, &head, &body).await?;
            "raw"
        };
        macro_rules! log_upload {
            ($level:expr) => {
                tracing::event!(
                    target: "portl_delta",
                    $level,
                    event = "portl.delta.upload",
                    protocol = if tag == HTTP { "http" } else { "ws" },
                    mode,
                    head_bytes = head.len(),
                    body_bytes,
                    framed_bytes = stats.framed_bytes - before,
                    queue_us = timing.queue_us,
                    encode_us = timing.work_us,
                );
            };
        }
        if tag == HTTP {
            log_upload!(tracing::Level::INFO);
        } else {
            log_upload!(tracing::Level::DEBUG);
        }
    }
    stats.framed_bytes += 1;
    writer.write_u8(END).await?;
    attempts.finished = true;
    Ok(attempts.stats)
}

// Append exactly len bytes into spare capacity without zero-filling or consuming
// a byte of the following record. Lengths are checked at the call sites.
async fn read_part<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    len: usize,
) -> Result<()> {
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

async fn read_plain<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<()> {
    let mut header = [PLAIN; PLAIN_OVERHEAD];
    reader.read_exact(&mut header[1..]).await?;
    let mut fields = &header[1..];
    let head_len = usize::from(fields.get_u16());
    let body_len = fields.get_u32() as usize;
    let check = fields.get_u64();
    ensure!(
        (1..=MAX_HEAD).contains(&head_len) && body_len <= MAX_BODY,
        "invalid plain record lengths"
    );
    let mut request = BytesMut::new();
    read_part(reader, &mut request, head_len + body_len).await?;
    ensure!(
        guard(&header[..PLAIN_GUARD], &request) == check,
        "invalid plain record"
    );
    let head = &request[..head_len];
    ensure!(
        upload::valid_plain_http(head, body_len),
        "invalid plain HTTP head"
    );
    exchange.plain(head.starts_with(b"HEAD "));
    writer.write_all(&request).await?;
    Ok(())
}

async fn inflate(
    encoded: Encoded,
    anchor: Option<Anchor>,
    ws_head: Option<Bytes>,
) -> Result<(Bytes, Bytes)> {
    // Only single-segment frames tie their window to the checked output size.
    let inline = small_work(encoded.len as usize, anchor.as_ref())
        && encoded
            .payload
            .get(4)
            .is_some_and(|flags| flags & 0x20 != 0);
    let (decoded, _) = compute(&CPU, inline, move || {
        let body = codec::decode(&encoded, anchor.as_ref())?;
        let wire = wire_body(ws_head.as_deref(), body.clone())?;
        Ok((body, wire))
    })
    .await?;
    Ok(decoded)
}

async fn read_framed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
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
    if tag == MASKED {
        masked::validate(head_len, base, keep, len, payload_len, ws.as_ref())?;
    } else {
        ensure!(
            (1..=MAX_HEAD).contains(&head_len)
                && (tag == HTTP || matches!(head_len, 6 | 8 | 14))
                && len as usize <= MAX_BODY
                && payload_len > 0
                && payload_len < (len as usize).saturating_sub(COMPRESSED_OVERHEAD),
            "invalid compressed record lengths"
        );
    }
    if tag != HTTP {
        ensure!(
            seq == next_ws(ws.as_ref())?,
            "unexpected WebSocket sequence"
        );
    }
    let mut head = BytesMut::new();
    read_part(reader, &mut head, head_len).await?;
    let head = head.freeze();
    ensure!(
        guard(&bytes[..GUARD_OFFSET], &head) == check,
        "invalid delta header"
    );
    let scope = if tag == HTTP {
        upload::valid_http(&head, len as usize, seq != 0)?
    } else {
        None
    };
    let (body, wire) = if tag == MASKED {
        masked::read(reader, &head, ws.take(), keep, payload_len, sum).await?
    } else {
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
            exchange.lookup(seq, base, scope)?
        } else {
            ws.take()
        };
        inflate(encoded, anchor, (tag == WS).then(|| head.clone())).await?
    };
    // Nothing, including the original header, is dispatched until the entire
    // request and its mask have been checked. Never retry a partial write.
    if tag == HTTP {
        exchange.begin(seq, body);
    } else {
        exchange.websocket();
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
    let mut raw_state = RawState::Boundary;
    let mut ws = None;
    let mut pmd = None;
    loop {
        tokio::task::consume_budget().await;
        let tag = reader.read_u8().await?;
        if matches!(tag, WS | MASKED) {
            raw_state = RawState::Opaque;
        } else if matches!(tag, HTTP | PLAIN) && matches!(raw_state, RawState::Body(_)) {
            // Framed HTTP interrupting an opaque body cannot restore its boundary.
            exchange.bypass();
            raw_state = RawState::Opaque;
        }
        match tag {
            END => {
                ensure!(reader.read(&mut [0]).await? == 0, "data after delta end");
                return Ok(());
            }
            RAW => {
                let len = reader.read_u32().await? as usize;
                ensure!((1..=MAX_RAW).contains(&len), "invalid raw record length");
                raw.clear();
                read_part(&mut reader, &mut raw, len).await?;
                raw_state.observe(exchange, &raw, || exchange.raw(&raw));
                writer.write_all(&raw).await?;
            }
            PLAIN => read_plain(&mut reader, writer, exchange).await?,
            HTTP | WS => {
                read_framed(tag, &mut reader, writer, exchange, &mut ws).await?;
            }
            MASKED if exchange.allows_masked() => {
                read_framed(MASKED, &mut reader, writer, exchange, &mut pmd).await?;
            }
            _ => bail!("unknown delta record"),
        }
    }
}

#[cfg(test)]
mod tests;
