//! Prefix deltas over opaque permessage-deflate bytes. Never run a compressor
//! on these frames or share their history with HTTP or plain WebSocket text.

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xxhash_rust::xxh64::xxh64;

use super::super::codec::common_prefix;
use super::{Anchor, Encoded, MASKED, Stats, next_ws, prefix, read_part, upload, ws_anchor};

pub(super) async fn write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stats: &mut Stats,
    previous: &mut Option<Anchor>,
    head: &[u8],
    body: Bytes,
) -> Result<()> {
    let seq = next_ws(previous.as_ref())?;
    // Even an unrelated frame is the next base. A seed costs just the fixed
    // header; skipping it would prevent reuse on the following turn.
    let (base, keep) = previous.take().map_or((0, 0), |anchor| {
        let keep = common_prefix(&anchor.body, &body);
        (if keep == 0 { 0 } else { anchor.seq }, keep)
    });
    let encoded = Encoded {
        base,
        keep: keep.try_into()?,
        len: body.len().try_into()?,
        sum: xxh64(&body, 0),
        payload: body.slice(keep..),
    };
    let header = prefix(MASKED, seq, head, &encoded)?;
    stats.upstream_bytes += (head.len() + body.len()) as u64;
    stats.framed_bytes += (header.len() + head.len() + encoded.payload.len()) as u64;
    stats.masked_seeds += u64::from(encoded.keep == 0);
    stats.masked_reused_bytes += u64::from(encoded.keep);
    *previous = Some(ws_anchor(seq, body));
    let mut record = Buf::chain(header.as_slice(), head).chain(encoded.payload);
    writer.write_all_buf(&mut record).await?;
    Ok(())
}

pub(super) fn validate(
    head_len: usize,
    base: u64,
    keep: u32,
    len: u32,
    payload_len: usize,
    previous: Option<&Anchor>,
) -> Result<()> {
    let len = len as usize;
    let keep = keep as usize;
    let canonical = if u16::try_from(len).is_ok() { 8 } else { 14 };
    ensure!(
        (upload::MIN_MASKED..=upload::MAX_MASKED).contains(&len)
            && head_len == canonical
            && len.checked_sub(keep) == Some(payload_len),
        "invalid masked record lengths"
    );
    ensure!(
        if keep == 0 {
            base == 0
        } else {
            previous.is_some_and(|a| a.seq == base && keep <= a.body.len())
        },
        "invalid masked record base"
    );
    Ok(())
}

pub(super) async fn read<R: AsyncRead + Unpin>(
    reader: &mut R,
    head: &Bytes,
    previous: Option<Anchor>,
    keep: u32,
    payload_len: usize,
    sum: u64,
) -> Result<(Bytes, Bytes)> {
    // The old base is exclusive to this stream. Retain its prefix in place,
    // including when a shorter frame needs no literal bytes at all.
    let mut body = previous.map_or_else(BytesMut::new, |a| BytesMut::from(a.body));
    body.truncate(keep as usize);
    read_part(reader, &mut body, payload_len).await?;
    ensure!(xxh64(&body, 0) == sum, "masked record checksum mismatch");
    let mut wire = BytesMut::from(&body[..]);
    upload::mask_pmd(head, &mut wire)?;
    Ok((body.freeze(), wire.freeze()))
}
