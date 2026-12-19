//! Request-body codec compatible with OMP's `delta-tunnel-frame.ts` (19.8.2).

use std::borrow::Cow;
use std::io::Cursor;

use anyhow::{Context, Result, anyhow, ensure};
use bytes::Bytes;
use xxhash_rust::xxh64::xxh64;
use zstd::zstd_safe::{self, CCtx, CParameter, DCtx, DParameter};

use super::{MAX_BODY, MAX_REPLY};

const MAX_PAYLOAD: usize = MAX_BODY + 65_536;
const WINDOW_LOG: u32 = 26;

#[derive(Clone)]
pub struct Anchor {
    pub seq: u64,
    pub body: Bytes,
    pub reply: Bytes,
}

#[derive(Clone)]
pub struct Encoded {
    pub base: u64,
    pub keep: u32,
    pub len: u32,
    pub sum: u64,
    pub payload: Bytes,
}

impl Anchor {
    fn validate(&self) -> Result<()> {
        ensure!(self.seq != 0, "invalid delta base");
        ensure!(self.body.len() <= MAX_BODY, "delta base too large");
        ensure!(self.reply.len() <= MAX_REPLY, "delta reply too large");
        Ok(())
    }

    fn dictionary(&self, keep: usize) -> Cow<'_, [u8]> {
        let rest = &self.body[keep..];
        if self.reply.is_empty() {
            Cow::Borrowed(rest)
        } else if rest.is_empty() {
            Cow::Borrowed(&self.reply)
        } else {
            Cow::Owned([rest, self.reply.as_ref()].concat())
        }
    }

    fn encoding_prefix(&self, keep: usize, suffix_len: usize) -> Cow<'_, [u8]> {
        // Offsets count backwards from the end of the raw prefix. The decoder
        // can supply the full OMP history even if we only search its tail.
        // Bound the bytes copied and indexed for a small edit, not just the
        // table size. A 144 KiB rewrite can still search all 2.25 MiB.
        let budget = (16 * suffix_len).max(8 * 1024);
        if self.reply.len() >= budget {
            return Cow::Borrowed(&self.reply[self.reply.len() - budget..]);
        }
        let start = self.body.len().saturating_sub(budget - self.reply.len());
        self.dictionary(keep.max(start))
    }
}

pub(super) fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let mut end = a.len().min(b.len());
    let mut offset = 0;
    // Skip equal blocks with bulk comparisons, then narrow the first mismatch
    // to one small block before scanning individual bytes.
    for width in [65_536, 1024] {
        while offset < end {
            let next = (offset + width).min(end);
            if a[offset..next] != b[offset..next] {
                end = next;
                break;
            }
            offset = next;
        }
    }
    offset
        + a[offset..end]
            .iter()
            .zip(&b[offset..end])
            .take_while(|(x, y)| x == y)
            .count()
}

fn checked(result: zstd_safe::SafeResult) -> Result<usize> {
    result.map_err(|code| anyhow!("delta zstd: {}", zstd_safe::get_error_name(code)))
}

fn compress_suffix(suffix: &[u8], dictionary: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = CCtx::try_create().context("delta encoder unavailable")?;
    checked(encoder.set_parameter(CParameter::CompressionLevel(3)))?;
    checked(encoder.set_parameter(CParameter::ChecksumFlag(true)))?;
    checked(encoder.set_parameter(CParameter::WindowLog(WINDOW_LOG)))?;
    if !dictionary.is_empty() {
        // At level 3 the two match tables use four bytes per entry. Size
        // them for the searchable history, with room for a normal level-3
        // source table on long inputs and a combined ceiling of 3 MiB.
        let work = dictionary.len().max(suffix.len().min(128 * 1024));
        let log = work.next_power_of_two().ilog2().clamp(12, 19);
        checked(encoder.set_parameter(CParameter::HashLog(log)))?;
        checked(encoder.set_parameter(CParameter::ChainLog(log - 1)))?;
        // ref_prefix treats arbitrary bytes as raw history even when they start
        // with zstd's trained-dictionary magic. load_dictionary auto-detects it.
        checked(encoder.ref_prefix(dictionary))?;
    }
    let mut payload = Vec::with_capacity(zstd_safe::compress_bound(suffix.len()));
    checked(encoder.compress2(&mut payload, suffix))?;
    ensure!(payload.len() <= MAX_PAYLOAD, "delta payload too large");
    Ok(payload)
}

pub fn encode(body: &[u8], anchor: Option<&Anchor>) -> Result<Encoded> {
    ensure!(body.len() <= MAX_BODY, "delta body too large");
    let (base, keep) = if let Some(anchor) = anchor {
        anchor.validate()?;
        (anchor.seq, common_prefix(&anchor.body, body))
    } else {
        (0, 0)
    };
    let suffix = &body[keep..];
    let mut payload = if let Some(anchor) = anchor.filter(|_| suffix.len() >= 8) {
        compress_suffix(suffix, &anchor.encoding_prefix(keep, suffix.len()))?
    } else {
        // A tiny block has no useful matches. Don't even assemble its prefix.
        compress_suffix(suffix, &[])?
    };
    // Release large unused output reservations before queuing behind QUIC
    // flow control. Avoid reallocating marginal or already small frames.
    if payload.capacity() >= 64 * 1024 && payload.len() < payload.capacity() / 2 {
        payload.shrink_to_fit();
    }
    Ok(Encoded {
        base,
        keep: keep.try_into()?,
        len: body.len().try_into()?,
        sum: xxh64(body, 0),
        payload: payload.into(),
    })
}

fn validate_frame(payload: &[u8], expected: usize) -> Result<()> {
    ensure!(payload.len() <= MAX_PAYLOAD, "delta payload too large");
    ensure!(
        payload.len() >= 6 && payload.starts_with(&zstd_safe::MAGICNUMBER.to_le_bytes()),
        "invalid delta frame"
    );
    let descriptor = payload[4];
    ensure!(descriptor & 4 != 0, "missing delta frame checksum");
    // WindowLogMax alone only limits the streaming decoder's allocations.
    // For a single segment the window is the content size. Otherwise the
    // descriptor encodes (log2(window) - 10) in its high five bits and an
    // additional fractional part in the low three (RFC 8878 §3.1.1.1.2).
    if descriptor & 0x20 == 0 {
        ensure!(
            u32::from(payload[5]) <= (WINDOW_LOG - 10) << 3,
            "delta window too large"
        );
    }
    if let Some(size) = zstd_safe::get_frame_content_size(payload)
        .map_err(|_| anyhow!("invalid delta frame size"))?
    {
        ensure!(size == expected as u64, "delta frame size mismatch");
    }
    ensure!(
        checked(zstd_safe::find_frame_compressed_size(payload))? == payload.len(),
        "trailing delta bytes"
    );
    Ok(())
}

pub fn decode(encoded: &Encoded, anchor: Option<&Anchor>) -> Result<Bytes> {
    let len = encoded.len as usize;
    let keep = encoded.keep as usize;
    ensure!(len <= MAX_BODY, "delta body too large");
    ensure!(keep <= len, "delta prefix exceeds body");
    let anchor = if encoded.base == 0 {
        ensure!(keep == 0, "delta prefix without base");
        None
    } else {
        let anchor = anchor
            .filter(|a| a.seq == encoded.base)
            .context("unknown delta base")?;
        anchor.validate()?;
        ensure!(keep <= anchor.body.len(), "delta prefix exceeds base");
        Some(anchor)
    };
    let expected = len - keep;
    validate_frame(&encoded.payload, expected)?;
    let dictionary = anchor
        // OMP may use the full prefix. Only skip it when even the minimum
        // zstd match length (three bytes) cannot fit in the output.
        .filter(|_| expected >= 3)
        .map(|a| a.dictionary(keep))
        .unwrap_or_default();
    let mut decoder = DCtx::try_create().context("delta decoder unavailable")?;
    checked(decoder.set_parameter(DParameter::WindowLogMax(WINDOW_LOG)))?;
    if !dictionary.is_empty() {
        checked(decoder.ref_prefix(&dictionary))?;
    }
    let body = if expected == 0 {
        // Even an unchanged or shortened request must carry a valid empty frame.
        checked(decoder.decompress(&mut [], &encoded.payload))?;
        anchor.map_or_else(Bytes::new, |a| a.body.slice(..keep))
    } else {
        let mut output = Cursor::new(Vec::with_capacity(len));
        if let Some(anchor) = anchor {
            output.get_mut().extend_from_slice(&anchor.body[..keep]);
            output.set_position(u64::from(encoded.keep));
        }
        let written = checked(decoder.decompress(&mut output, &encoded.payload))?;
        ensure!(written == expected, "delta decoded size mismatch");
        Bytes::from(output.into_inner())
    };
    ensure!(xxh64(&body, 0) == encoded.sum, "delta checksum mismatch");
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(body: impl Into<Bytes>) -> Anchor {
        Anchor {
            seq: 42,
            body: body.into(),
            reply: Bytes::new(),
        }
    }

    #[test]
    fn independent_frame_ignores_unrelated_history() -> Result<()> {
        let mut unrelated = anchor("other");
        unrelated.seq = 0;
        let mut frame = encode(b"abc", None)?;
        assert_eq!(frame.sum, 0x44bc_2cf5_ad77_0999);
        assert_eq!(decode(&frame, Some(&unrelated))?, "abc");
        frame.keep = 1;
        assert!(decode(&frame, Some(&unrelated)).is_err());
        assert!(encode(b"abc", Some(&unrelated)).is_err());
        Ok(())
    }

    #[test]
    fn raw_history_includes_unkept_body_then_reply() -> Result<()> {
        let prefix = vec![b'a'; 65_539];
        let rest: Vec<_> = (0..8192_u32).flat_map(u32::to_le_bytes).collect();
        let reply: Vec<_> = (8192..16384_u32).flat_map(u32::to_le_bytes).collect();
        let magic = zstd_safe::MAGIC_DICTIONARY.to_le_bytes();
        let mut base = anchor([prefix.as_slice(), &magic, &rest].concat());
        base.reply = reply.into();
        let body = [prefix.as_slice(), b"!", &rest, &base.reply].concat();
        let frame = encode(&body, Some(&base))?;
        assert_eq!(frame.keep as usize, prefix.len());
        assert_eq!(decode(&frame, Some(&base))?, body);
        let mut missing_reply = base.clone();
        missing_reply.reply = Bytes::new();
        assert!(decode(&frame, Some(&missing_reply)).is_err());
        base.body = prefix.into();
        assert!(decode(&frame, Some(&base)).is_err());
        Ok(())
    }

    #[test]
    fn decoder_accepts_matches_before_the_encoder_search_tail() -> Result<()> {
        let body: Vec<_> = (0..1024_u32).flat_map(u32::to_le_bytes).collect();
        let mut previous = vec![b'!'; MAX_REPLY];
        previous[1..=body.len()].copy_from_slice(&body);
        let mut base = anchor(previous);
        // Simulate a peer searching all of the unkept body, not just its tail.
        let frame = Encoded {
            base: base.seq,
            keep: 0,
            len: body.len().try_into()?,
            sum: xxh64(&body, 0),
            payload: compress_suffix(&body, &base.body)?.into(),
        };
        assert_eq!(decode(&frame, Some(&base))?, body);
        base.body = base.body.slice(body.len() + 1..);
        assert!(decode(&frame, Some(&base)).is_err());
        Ok(())
    }

    #[test]
    fn short_edit_uses_the_tail_of_a_long_raw_reply() -> Result<()> {
        let mut base = anchor("keep-old");
        let mut reply = zstd_safe::MAGIC_DICTIONARY
            .to_le_bytes()
            .repeat(MAX_REPLY / 4);
        let tail: Vec<_> = (0..1024_u32).flat_map(u32::to_le_bytes).collect();
        reply[MAX_REPLY - tail.len()..].copy_from_slice(&tail);
        base.reply = reply.into();
        let body = [b"keep-".as_slice(), &tail].concat();
        let frame = encode(&body, Some(&base))?;
        assert_eq!(decode(&frame, Some(&base))?, body);
        base.reply = Bytes::new();
        assert!(decode(&frame, Some(&base)).is_err());
        Ok(())
    }

    #[test]
    fn empty_suffix_still_checks_frame_and_full_body() -> Result<()> {
        let base = anchor("previous");
        for body in [b"previous".as_slice(), b"prev", b""] {
            let mut frame = encode(body, Some(&base))?;
            assert_eq!(frame.keep, frame.len);
            assert_eq!(decode(&frame, Some(&base))?, body);
            frame.sum ^= 1;
            assert!(decode(&frame, Some(&base)).is_err());
            frame.sum ^= 1;
            let mut corrupted = frame.payload.to_vec();
            *corrupted.last_mut().unwrap() ^= 1;
            frame.payload = corrupted.into();
            assert!(decode(&frame, Some(&base)).is_err());
            frame.payload = encode(b"extra", None)?.payload;
            assert!(decode(&frame, Some(&base)).is_err());
        }
        Ok(())
    }

    #[test]
    fn requires_one_complete_non_skippable_frame() -> Result<()> {
        let mut frame = encode(b"", None)?;
        let original = frame.payload;
        for payload in [
            Vec::new(),
            original[..original.len() - 1].to_vec(),
            [original.as_ref(), b"x"].concat(),
            [original.as_ref(), &original].concat(),
            [zstd_safe::MAGIC_SKIPPABLE_START.to_le_bytes(), [0; 4]].concat(),
            zstd::bulk::compress(b"", 3)?,
        ] {
            frame.payload = payload.into();
            assert!(decode(&frame, None).is_err());
        }
        Ok(())
    }

    #[test]
    fn bounds_window_even_when_frame_omits_content_size() -> Result<()> {
        let mut frame = encode(b"", None)?;
        // Non-single-segment frame, checksum, no content size, final empty block.
        let mut payload = zstd_safe::MAGICNUMBER.to_le_bytes().to_vec();
        payload.extend_from_slice(&[4, 0x80, 1, 0, 0]);
        payload.extend_from_slice(&frame.sum.to_le_bytes()[..4]);
        frame.payload = Bytes::copy_from_slice(&payload);
        assert!(decode(&frame, None)?.is_empty());
        payload[5] += 1;
        frame.payload = payload.into();
        assert!(decode(&frame, None).is_err());
        Ok(())
    }

    #[test]
    fn rejects_stale_bases_and_inconsistent_lengths() -> Result<()> {
        let mut base = anchor("abc");
        let mut frame = encode(b"abcdef", Some(&base))?;
        assert!(decode(&frame, None).is_err());
        base.seq += 1;
        assert!(decode(&frame, Some(&base)).is_err());
        base.seq -= 1;
        frame.keep = 4;
        assert!(decode(&frame, Some(&base)).is_err());
        frame.keep = 3;
        for len in [2, 5, 7, u32::MAX] {
            frame.len = len;
            assert!(decode(&frame, Some(&base)).is_err());
        }
        Ok(())
    }

    #[test]
    fn enforces_body_payload_and_history_limits() -> Result<()> {
        let mut base = anchor(vec![0; MAX_BODY + 1]);
        assert!(encode(&base.body, None).is_err());
        let mut frame = encode(b"x", None)?;
        frame.base = base.seq;
        assert!(encode(b"x", Some(&base)).is_err());
        assert!(decode(&frame, Some(&base)).is_err());
        base.body = Bytes::new();
        base.reply = vec![0; MAX_REPLY + 1].into();
        assert!(encode(b"x", Some(&base)).is_err());
        assert!(decode(&frame, Some(&base)).is_err());
        frame.base = 0;
        frame.payload = vec![0; MAX_PAYLOAD + 1].into();
        assert!(decode(&frame, None).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod rewrite_profile {
    use std::time::{Duration, Instant};

    use anyhow::Result;

    use super::{Anchor, MAX_BODY, MAX_REPLY, decode, encode};

    // Run the release lib test binary directly under /usr/bin/time -l with
    // PORTL_DELTA_REWRITE=1 --exact delta::codec::rewrite_profile::large_rewrites
    // --nocapture. This excludes Cargo, the transport and all other workloads.
    #[test]
    fn large_rewrites() -> Result<()> {
        let measure = std::env::var_os("PORTL_DELTA_REWRITE").is_some();
        let rounds = if measure { 32 } else { 1 };
        let mut state = 1_u32;
        let mut text = |size: usize| {
            (0..size)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    b'A' + (state >> 28) as u8
                })
                .collect()
        };
        for size in [MAX_BODY / 2, MAX_BODY] {
            let base = Anchor {
                seq: 1,
                body: text(size),
                reply: text(MAX_REPLY),
            };
            // Rewrite from byte zero, change a field every 16 KiB, then
            // append the previous answer in place of the old final section.
            let mut body = base.body.to_vec();
            let (history, answer) = body.split_at_mut(size - MAX_REPLY);
            for block in history.chunks_exact_mut(16 * 1024) {
                block[..4].copy_from_slice(b"edit");
            }
            answer.copy_from_slice(&base.reply);
            let mut encoded = Duration::ZERO;
            let mut decoded = Duration::ZERO;
            let mut payload_bytes = 0;
            for _ in 0..rounds {
                let start = Instant::now();
                let frame = encode(&body, Some(&base))?;
                encoded += start.elapsed();
                payload_bytes += frame.payload.len();
                let start = Instant::now();
                let restored = decode(&frame, Some(&base))?;
                decoded += start.elapsed();
                assert_eq!(restored, body);
            }
            if measure {
                println!(
                    "rewrite body_B={size} reply_B={MAX_REPLY} n={rounds} payload_B_total={payload_bytes} encode_us_total={} decode_us_total={}",
                    encoded.as_micros(),
                    decoded.as_micros()
                );
            }
        }
        Ok(())
    }
}
