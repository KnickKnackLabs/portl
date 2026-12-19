//! v3 replies: a big-endian u16 length, with the high bits selecting a raw
//! reset (00), a tiny literal preserving history (01), or compressed data (10).
//! Compressed lengths exclude the following u16 plain length. Zero precedes FIN.
//!
//! An epoch is a sequence of `ZSTD_e_flush` outputs, *not* a complete zstd file.
//! A raw reset discards the unfinished frame. No block may straddle records, and
//! no header, trailer or other out-of-scope byte enters the compression history.

use std::io;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::BufMut;
use iroh::endpoint::ReadError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective::ZSTD_e_flush;
use zstd::zstd_safe::{
    self, CCtx, CParameter, DCtx, DParameter, InBuffer, OutBuffer, ResetDirective,
};

use super::history::Exchange;
use super::response::{Kind, Span};

pub(super) const LIMIT: usize = 8192;
const TINY: usize = 16;
const CHECKPOINT: u64 = 32 * 1024;
const LITERAL: u16 = 0x4000;
const COMPRESSED: u16 = 0x8000;
const FLAGS: u16 = LITERAL | COMPRESSED;
const WINDOW_LOG: u32 = 15;
// Standard magic, no flags (including no content size), exactly a 32 KiB window.
const HEADER: [u8; 6] = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x28];

fn max_payload() -> usize {
    zstd_safe::compress_bound(LIMIT) + HEADER.len()
}

fn checked(result: zstd_safe::SafeResult) -> Result<usize> {
    result.map_err(|_| anyhow!("delta reply zstd failure"))
}

// A peer's transport error can contain its application-supplied close reason.
fn transport<T>(result: io::Result<T>) -> Result<T> {
    result.map_err(|error| anyhow!("delta reply I/O: {:?}", error.kind()))
}

// Consuming all input is not enough: a streaming decoder can accept a partial
// next block and buffer it. Check the RFC 8878 block envelopes independently.
fn validate(payload: &[u8], plain_len: usize, fresh: bool) -> Result<()> {
    ensure!(
        (1..=LIMIT).contains(&plain_len) && (1..=max_payload()).contains(&payload.len()),
        "invalid compressed reply lengths"
    );
    let mut blocks = if fresh {
        payload
            .strip_prefix(&HEADER)
            .context("invalid reply zstd header")?
    } else {
        payload
    };
    ensure!(!blocks.is_empty(), "missing reply zstd block");
    while !blocks.is_empty() {
        let [a, b, c, rest @ ..] = blocks else {
            bail!("truncated reply zstd block header");
        };
        let header = u32::from_le_bytes([*a, *b, *c, 0]);
        let size = (header >> 3) as usize;
        ensure!(
            header & 1 == 0 && size != 0,
            "final or empty reply zstd block"
        );
        let stored = match (header >> 1) & 3 {
            0 | 1 if size > plain_len => bail!("oversized reply zstd block"),
            0 | 2 => size,
            1 => 1, // RLE: size is the regenerated length.
            _ => bail!("reserved reply zstd block type"),
        };
        blocks = rest.get(stored..).context("truncated reply zstd block")?;
    }
    Ok(())
}

#[derive(Default)]
struct Compressor {
    context: Option<CCtx<'static>>,
    active: bool,
}

impl Compressor {
    fn flush(&mut self, bytes: &[u8], wire: &mut Vec<u8>) -> Result<()> {
        let context = if let Some(context) = &mut self.context {
            if !self.active {
                checked(context.reset(ResetDirective::SessionOnly))?;
            }
            context
        } else {
            let mut context = CCtx::try_create().context("reply encoder unavailable")?;
            for parameter in [
                CParameter::CompressionLevel(1),
                CParameter::WindowLog(WINDOW_LOG),
                CParameter::HashLog(15),
                CParameter::ContentSizeFlag(false),
                CParameter::ChecksumFlag(false),
                CParameter::DictIdFlag(false),
            ] {
                checked(context.set_parameter(parameter))?;
            }
            self.context.insert(context)
        };

        // Compress straight into this read's wire buffer after the raw prefix.
        let record = wire.len();
        wire.reserve(4 + HEADER.len() + zstd_safe::compress_bound(bytes.len()));
        wire.put_u16(0);
        wire.put_u16(u16::try_from(bytes.len())?);
        let start = wire.len();
        let mut output = OutBuffer::around_pos(wire, start);
        let mut input = InBuffer::around(bytes);
        loop {
            let before = (input.pos(), output.pos());
            let pending = checked(context.compress_stream2(&mut output, &mut input, ZSTD_e_flush))?;
            if pending == 0 && input.pos() == bytes.len() {
                break;
            }
            ensure!(
                before != (input.pos(), output.pos()) && output.pos() < output.capacity(),
                "incomplete reply zstd flush"
            );
        }
        let payload = &wire[start..];
        validate(payload, bytes.len(), !self.active)?;
        let word = COMPRESSED | u16::try_from(payload.len())?;
        wire[record..record + 2].copy_from_slice(&word.to_be_bytes());
        self.active = true;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(super) struct Report {
    pub(super) logical: u64,
    pub(super) framed: u64,
    pub(super) compressed: u64,
    pub(super) records: u64,
}

impl Report {
    fn record(&mut self, logical: usize, framed: usize, compressed: bool) {
        self.logical += logical as u64;
        self.framed += framed as u64;
        if compressed {
            self.compressed += logical as u64;
        }
        self.records += 1;
    }
}

#[derive(Default)]
struct Class {
    report: Report,
    literal_bytes: u64,
    disabled: bool,
}

#[derive(Default)]
pub(super) struct Encoder {
    compressor: Compressor,
    raw: Class,
    encoded: Class,
    sse: Class,
    ws: Class,
    pmd: Class,
    finished: bool,
}

impl Encoder {
    #[cfg(test)]
    pub(super) fn context_bytes(&self) -> usize {
        self.compressor.context.as_ref().map_or(0, CCtx::sizeof)
    }

    fn segment(&mut self, bytes: &[u8], kind: Kind, wire: &mut Vec<u8>) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let class = match kind {
            Kind::Raw => &mut self.raw,
            Kind::EncodedSse => &mut self.encoded,
            Kind::Sse => &mut self.sse,
            Kind::Ws => &mut self.ws,
            Kind::Pmd => &mut self.pmd,
        };
        let start = wire.len();
        let raw = matches!(kind, Kind::Raw | Kind::EncodedSse) || class.disabled;
        let compressed = !raw && bytes.len() > TINY;
        if compressed {
            self.compressor.flush(bytes, wire)?;
        } else {
            let mut word = u16::try_from(bytes.len())?;
            if raw {
                // Reset lazily on the next compressed record, retaining workspace only.
                self.compressor.active = false;
            } else {
                word |= LITERAL;
                class.literal_bytes += bytes.len() as u64;
            }
            wire.put_u16(word);
            wire.extend_from_slice(bytes);
        }
        let report = &mut class.report;
        report.record(bytes.len(), wire.len() - start, compressed);
        // Never roll back a flush. Only an upgraded socket has a single scope
        // lasting to EOF, so the loss decision cannot spill into another reply.
        if matches!(kind, Kind::Ws | Kind::Pmd)
            && report.logical >= CHECKPOINT
            && report.framed > report.logical
        {
            class.disabled = true;
        }
        Ok(())
    }

    pub(super) fn push(&mut self, input: &[u8], span: Span, wire: &mut Vec<u8>) -> Result<()> {
        ensure!(
            (1..=LIMIT).contains(&input.len()),
            "invalid reply read size"
        );
        let Span { kind, range } = span;
        if kind == Kind::Raw || range.is_empty() {
            return self.segment(input, Kind::Raw, wire);
        }
        ensure!(range.end <= input.len(), "invalid reply span");
        let tail = &input[range.end..];
        self.segment(&input[..range.start], Kind::Raw, wire)?;
        self.segment(&input[range], kind, wire)?;
        self.segment(tail, Kind::Raw, wire)
    }
}

// Count attempted records even if cancellation interrupts the corresponding
// write. The terminal two bytes belong to the stream, not any one class.
impl Drop for Encoder {
    fn drop(&mut self) {
        for (class, counts, reason) in [
            ("raw", &self.raw, "unscoped"),
            ("encoded_sse", &self.encoded, "content_encoding"),
            ("sse", &self.sse, "none"),
            ("ws", &self.ws, "none"),
            ("pmd", &self.pmd, "none"),
        ] {
            let report = &counts.report;
            if report.records != 0 {
                tracing::info!(
                    target: "portl_delta",
                    event = "portl.delta.reply",
                    class,
                    reason = if counts.disabled { "net_loss" } else { reason },
                    finished = self.finished,
                    logical_bytes = report.logical,
                    framed_bytes = report.framed,
                    compressed_bytes = report.compressed,
                    literal_bytes = counts.literal_bytes,
                    raw_bytes = report.logical - report.compressed - counts.literal_bytes,
                    records = report.records,
                );
            }
        }
    }
}

pub(super) async fn encode<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<()> {
    let mut encoder = Encoder::default();
    let mut input = vec![0; LIMIT];
    // One compressed record and at most two raw records, in one transport write.
    let mut wire = Vec::with_capacity(max_payload() + 8);
    loop {
        let n = transport(reader.read(&mut input).await)?;
        if n == 0 {
            transport(writer.write_u16(0).await)?;
            encoder.finished = true;
            return Ok(());
        }
        let bytes = &input[..n];
        wire.clear();
        encoder.push(bytes, exchange.observe(bytes), &mut wire)?;
        transport(writer.write_all(&wire).await)?;
        tokio::task::consume_budget().await;
    }
}

#[derive(Default)]
pub(super) struct Decoder {
    context: Option<DCtx<'static>>,
    active: bool,
    plain: Vec<u8>,
}

impl Decoder {
    #[cfg(test)]
    pub(super) fn context_bytes(&self) -> usize {
        self.context.as_ref().map_or(0, DCtx::sizeof)
    }

    pub(super) fn reset(&mut self) {
        self.active = false;
    }

    pub(super) fn unpack(&mut self, payload: &[u8], plain_len: usize) -> Result<&[u8]> {
        validate(payload, plain_len, !self.active)?;
        let context = if let Some(context) = &mut self.context {
            if !self.active {
                checked(context.reset(ResetDirective::SessionOnly))?;
            }
            context
        } else {
            let mut context = DCtx::try_create().context("reply decoder unavailable")?;
            checked(context.set_parameter(DParameter::WindowLogMax(WINDOW_LOG)))?;
            self.plain.resize(LIMIT + 1, 0);
            self.context.insert(context)
        };
        // One byte of slack distinguishes an exact fit from output retained
        // inside zstd. No bytes are exposed until the whole record validates.
        let mut output = OutBuffer::around(&mut self.plain[..=plain_len]);
        let mut input = InBuffer::around(payload);
        while input.pos() < payload.len() {
            let before = (input.pos(), output.pos());
            let hint = checked(context.decompress_stream(&mut output, &mut input))?;
            ensure!(
                hint != 0 && output.pos() <= plain_len && before != (input.pos(), output.pos()),
                "invalid reply zstd stream"
            );
        }
        ensure!(output.pos() == plain_len, "wrong reply zstd output length");
        self.active = true;
        Ok(&self.plain[..plain_len])
    }
}

/// Transport failures reading a v3 reply, without peer-supplied codes or reasons.
#[derive(Debug, thiserror::Error)]
pub enum ReplyReadError {
    #[error("QUIC reply stream reset")]
    Reset,
    #[error("QUIC reply stream closed")]
    Closed,
}

fn reply_read<T>(result: io::Result<T>) -> Result<T> {
    result.map_err(|error| {
        let source = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<ReadError>());
        match (source, error.kind()) {
            (Some(ReadError::Reset(_)), _) | (None, io::ErrorKind::ConnectionReset) => {
                ReplyReadError::Reset.into()
            }
            // FIN before a complete record and end marker violates the framing.
            (None, io::ErrorKind::UnexpectedEof) => anyhow!("truncated delta reply"),
            _ => ReplyReadError::Closed.into(),
        }
    })
}

fn reply_write(result: io::Result<()>) -> Result<()> {
    result
        .map_err(|error| io::Error::from(error.kind()))
        .context("write TCP response")
}

pub(super) async fn decode<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &mut W,
    exchange: &Exchange,
) -> Result<Report> {
    let mut report = Report::default();
    let mut decoder = Decoder::default();
    let mut scratch = vec![0; max_payload()];
    loop {
        let word = reply_read(reader.read_u16().await)?;
        if word == 0 {
            ensure!(
                reply_read(reader.read(&mut [0]).await)? == 0,
                "data after reply end"
            );
            report.framed += 2;
            return Ok(report);
        }
        let len = usize::from(word & !FLAGS);
        match word & FLAGS {
            0 | LITERAL => {
                let cap = if word & LITERAL == 0 { LIMIT } else { TINY };
                ensure!((1..=cap).contains(&len), "invalid literal reply length");
                if word & LITERAL == 0 {
                    decoder.reset();
                }
                // A prefix may already contain the first caller-visible bytes.
                // Never wait for the rest of a raw record before forwarding them.
                let mut left = len;
                while left != 0 {
                    let n = reply_read(reader.read(&mut scratch[..left]).await)?;
                    ensure!(n != 0, "truncated literal reply");
                    let bytes = &scratch[..n];
                    exchange.observe(bytes);
                    reply_write(writer.write_all(bytes).await)?;
                    left -= n;
                    tokio::task::consume_budget().await;
                }
                report.record(len, len + 2, false);
            }
            COMPRESSED => {
                ensure!(
                    (1..=scratch.len()).contains(&len),
                    "invalid compressed reply length"
                );
                let plain_len = usize::from(reply_read(reader.read_u16().await)?);
                ensure!(
                    (1..=LIMIT).contains(&plain_len),
                    "invalid plain reply length"
                );
                let payload = &mut scratch[..len];
                reply_read(reader.read_exact(payload).await)?;
                let bytes = decoder.unpack(payload, plain_len)?;
                exchange.observe(bytes);
                reply_write(writer.write_all(bytes).await)?;
                report.record(plain_len, len + 4, true);
                tokio::task::consume_budget().await;
            }
            _ => bail!("reserved reply flags"),
        }
    }
}

#[cfg(test)]
mod tests;
