use std::io;
use std::mem;
use std::time::Duration;

use anyhow::{Result, ensure};
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use httparse::{Header, Request, Status};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use super::{MAX_BODY, MAX_HEAD};

const PREFETCH: usize = 8 * 1024;
const RAW_CHUNK: usize = 64 * 1024;
// Absolute budgets, not idle timers: a slow trickle must not hold up a TCP peer.
const PREFIX_WAIT: Duration = Duration::from_millis(100);
const BODY_WAIT: Duration = Duration::from_millis(250);

pub(super) enum Upload {
    Raw(Bytes),
    Http {
        head: Bytes,
        body: Bytes,
        scope: Option<[u8; 32]>,
    },
    Ws {
        head: Bytes,
        body: Bytes,
    },
}

#[derive(Clone, Copy)]
enum Mode {
    Http,
    Ws { fragmented: bool },
    Raw,
}

pub(super) struct UploadReader<R> {
    reader: R,
    mode: Mode,
    pending: BytesMut,
    body: BytesMut,
    // Stream unsupported WS frames without buffering their declared payloads.
    raw_left: u64,
}

impl<R: AsyncRead + Unpin> UploadReader<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            mode: Mode::Http,
            pending: BytesMut::new(),
            body: BytesMut::new(),
            raw_left: 0,
        }
    }

    pub(super) async fn next(&mut self) -> Result<Option<Upload>> {
        let raw = self.raw_left != 0 || matches!(self.mode, Mode::Raw);
        // Wait indefinitely only when there is nothing to forward yet.
        if self.pending.is_empty()
            && !self
                .read_more(if raw { RAW_CHUNK } else { PREFETCH })
                .await?
        {
            return Ok(None);
        }
        if raw {
            return Ok(Some(self.raw()));
        }
        let Some(n) = timeout(PREFIX_WAIT, self.header_len())
            .await
            .unwrap_or(Ok(None))?
        else {
            return Ok(Some(self.passthrough()));
        };
        let (len, scope) = match self.mode {
            Mode::Http => match classify(&self.pending[..n], true) {
                Some(Http::Upgrade) => {
                    self.mode = Mode::Ws { fragmented: false };
                    return Ok(Some(Upload::Raw(self.pending.split_to(n).freeze())));
                }
                // Bytes beyond this request could belong to a pipeline. Don't guess.
                Some(Http::Post { len, scope }) if self.pending.len() <= n + len => (len, scope),
                _ => return Ok(Some(self.passthrough())),
            },
            Mode::Ws { fragmented } => {
                let Some(len) = frame_len(&self.pending[..n]) else {
                    return Ok(Some(self.passthrough()));
                };
                let first = self.pending[0];
                if first != 0x81
                    || self.pending[1] & 0x80 == 0
                    || fragmented
                    || len > MAX_BODY as u64
                {
                    let opcode = first & 0x0f;
                    let fin = first & 0x80 != 0;
                    if first & 0x70 != 0
                        || !matches!(opcode, 0..=2 | 8..=10)
                        || (opcode >= 8 && (!fin || len > 125))
                        || (opcode < 8 && (opcode == 0) != fragmented)
                    {
                        return Ok(Some(self.passthrough()));
                    }
                    if opcode < 8 {
                        self.mode = Mode::Ws { fragmented: !fin };
                    }
                    self.raw_left = n as u64 + len;
                    return Ok(Some(self.raw()));
                }
                (usize::try_from(len)?, None)
            }
            Mode::Raw => unreachable!(),
        };
        self.read_body(n, len).await?;
        let head = self.pending.split_to(n).freeze();
        let mut body = mem::take(&mut self.body);
        if body.len() < len {
            // Timeout or EOF. The body includes every byte prefetched after head.
            self.pending = body;
            self.mode = Mode::Raw;
            return Ok(Some(Upload::Raw(head)));
        }
        Ok(Some(if matches!(self.mode, Mode::Http) {
            // No pipeline was prefetched. Release the header allocation, even
            // if this reader now waits indefinitely for the next request.
            self.pending = BytesMut::new();
            Upload::Http {
                head,
                body: body.freeze(),
                scope,
            }
        } else {
            self.pending.advance(len.min(self.pending.len()));
            mask(&head, &mut body)?;
            Upload::Ws {
                head,
                body: body.freeze(),
            }
        }))
    }

    async fn read_more(&mut self, max: usize) -> io::Result<bool> {
        let room = max - self.pending.len();
        self.pending
            .reserve(if self.pending.is_empty() { room } else { 1 });
        Ok(self
            .reader
            .read_buf(&mut (&mut self.pending).limit(room))
            .await?
            != 0)
    }

    async fn header_len(&mut self) -> io::Result<Option<usize>> {
        let mut start = 0;
        loop {
            let buf = &self.pending;
            match self.mode {
                Mode::Http => {
                    if ![b"POST /".as_slice(), b"GET /"]
                        .iter()
                        .any(|p| buf.starts_with(p) || p.starts_with(buf))
                    {
                        return Ok(None);
                    }
                    if let Some(end) = buf[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                        return Ok(Some(start + end + 4));
                    }
                    start = buf.len().saturating_sub(3);
                }
                Mode::Ws { .. } => {
                    if let Some(&second) = buf.get(1) {
                        let n = frame_head_len(second);
                        if buf.len() >= n {
                            return Ok(Some(n));
                        }
                    }
                }
                Mode::Raw => unreachable!(),
            }
            if buf.len() >= MAX_HEAD || !self.read_more(MAX_HEAD).await? {
                return Ok(None);
            }
        }
    }

    async fn read_body(&mut self, n: usize, len: usize) -> io::Result<()> {
        // An anchor can outlive the TCP connection. Never give it a slice whose
        // allocation also contains credentials, a mask, or a subsequent request.
        if self.body.is_empty() {
            self.body.reserve(len);
            self.body
                .extend_from_slice(&self.pending[n..self.pending.len().min(n + len)]);
        }
        if self.body.len() < len {
            timeout(BODY_WAIT, async {
                while self.body.len() < len {
                    let room = len - self.body.len();
                    if self
                        .reader
                        .read_buf(&mut (&mut self.body).limit(room))
                        .await?
                        == 0
                    {
                        break;
                    }
                }
                Ok::<(), io::Error>(())
            })
            .await
            .unwrap_or(Ok(()))?;
        }
        Ok(())
    }

    fn passthrough(&mut self) -> Upload {
        self.mode = Mode::Raw;
        self.raw()
    }

    fn raw(&mut self) -> Upload {
        let mut n = self.pending.len().min(RAW_CHUNK);
        if self.raw_left != 0 {
            n = n.min(usize::try_from(self.raw_left).unwrap_or(usize::MAX));
            self.raw_left -= n as u64;
        }
        Upload::Raw(self.pending.split_to(n).freeze())
    }
}

enum Http {
    Upgrade,
    Post { len: usize, scope: Option<[u8; 32]> },
}

pub(super) fn valid_http(head: &[u8], len: usize) -> bool {
    matches!(classify(head, false), Some(Http::Post { len: n, .. }) if n == len)
}

fn named(name: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| name.eq_ignore_ascii_case(s))
}

fn classify(head: &[u8], with_scope: bool) -> Option<Http> {
    // httparse also accepts leading blank lines and bare LF. Neither is safe
    // when a downstream parser could disagree on the message boundary.
    if head.len() > MAX_HEAD
        || !(head.starts_with(b"POST /") || head.starts_with(b"GET /"))
        || !head.ends_with(b"\r\n\r\n")
        || head
            .split_inclusive(|&b| b == b'\n')
            .any(|line| !line.ends_with(b"\r\n"))
    {
        return None;
    }
    let mut slots = [httparse::EMPTY_HEADER; 96];
    let mut req = Request::new(&mut slots);
    if req.parse(head).ok()? != Status::Complete(head.len()) || req.version != Some(1) {
        return None;
    }
    let path = req.path?;
    if path.contains(['#', '\\']) {
        return None;
    }
    let headers = &*req.headers;
    for (i, h) in headers.iter().enumerate() {
        // Reject aliases some servers normalize to '-' as well as duplicates.
        if (h.name.contains('_') && !h.name.eq_ignore_ascii_case("session_id"))
            || named(
                h.name,
                &[
                    "expect",
                    "transfer-encoding",
                    "te",
                    "trailer",
                    "sec-websocket-extensions",
                ],
            )
            || headers[..i]
                .iter()
                .any(|prev| h.name.eq_ignore_ascii_case(prev.name))
        {
            return None;
        }
    }
    let get = |name: &str| {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    };
    let host = get("host")?;
    if host.is_empty()
        || host.contains(&b'@')
        || host.contains(&b',')
        || http::uri::Authority::try_from(host).is_err()
        || get("content-encoding").is_some_and(|v| !v.eq_ignore_ascii_case(b"identity"))
    {
        return None;
    }
    let length = get("content-length");
    let connection = get("connection");
    if req.method == Some("GET") {
        let mut upgrade = false;
        for token in connection?.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
            if token.eq_ignore_ascii_case(b"upgrade") {
                upgrade = true;
            } else if !token.eq_ignore_ascii_case(b"keep-alive") {
                return None;
            }
        }
        return (upgrade
            && length.is_none_or(|v| v == b"0")
            && get("upgrade")?.eq_ignore_ascii_case(b"websocket")
            && get("sec-websocket-version")? == b"13"
            && BASE64_STANDARD
                .decode_slice(get("sec-websocket-key")?, &mut [0; 18])
                .ok()?
                == 16)
            .then_some(Http::Upgrade);
    }
    let length = length?;
    if get("upgrade").is_some()
        || connection.is_some_and(|v| {
            !v.eq_ignore_ascii_case(b"close") && !v.eq_ignore_ascii_case(b"keep-alive")
        })
        || !json_type(get("content-type")?)
        || length.starts_with(b"0")
        || !length.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let len = str::from_utf8(length).ok()?.parse().ok()?;
    if len > MAX_BODY {
        return None;
    }
    let scope = if with_scope {
        request_scope(path, headers)
    } else {
        None
    };
    Some(Http::Post { len, scope })
}

fn json_type(value: &[u8]) -> bool {
    let mut parts = value.split(|&b| b == b';').map(<[u8]>::trim_ascii);
    if !parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case(b"application/json"))
    {
        return false;
    }
    parts.next().is_none_or(|v| {
        v.eq_ignore_ascii_case(b"charset=utf-8") || v.eq_ignore_ascii_case(b"charset=\"utf-8\"")
    }) && parts.next().is_none()
}

fn request_scope(path: &str, headers: &[Header<'_>]) -> Option<[u8; 32]> {
    let route = path.split('?').next()?;
    if !matches!(
        route.strip_prefix("/v1").unwrap_or(route),
        "/chat/completions" | "/completions" | "/messages" | "/responses" | "/responses/compact"
    ) && route != "/backend-api/codex/responses"
    {
        return None;
    }
    let mut credential = false;
    let mut session = false;
    for h in headers {
        let (seen, token) = if h.name.eq_ignore_ascii_case("authorization") {
            let (prefix, token) = h.value.split_at_checked(7)?;
            if !prefix.eq_ignore_ascii_case(b"bearer ") {
                return None;
            }
            (&mut credential, token)
        } else if named(h.name, &["x-api-key", "api-key", "x-goog-api-key"]) {
            (&mut credential, h.value)
        } else if named(
            h.name,
            &[
                "x-session-id",
                "session_id",
                "session-id",
                "x-codex-session-id",
                "x-openai-session-id",
            ],
        ) {
            (&mut session, h.value)
        } else {
            continue;
        };
        if *seen || token.is_empty() || !token.iter().all(|b| b.is_ascii_graphic() && *b != b',') {
            return None;
        }
        *seen = true;
    }
    if !credential || !session {
        return None;
    }
    // Include Host, every credential, tenant, cookie and unknown identity field.
    // Only omit framing and per-request tracing fields. No header bytes escape.
    let mut digest = Sha256::new();
    let mut field = |value: &[u8]| {
        digest.update(value.len().to_be_bytes());
        digest.update(value);
    };
    field(b"POST");
    field(path.as_bytes());
    for h in headers {
        if !named(
            h.name,
            &[
                "content-length",
                "traceparent",
                "tracestate",
                "x-request-id",
                "x-client-request-id",
            ],
        ) {
            field(h.name.as_bytes());
            field(h.value);
        }
    }
    Some(digest.finalize().into())
}

fn frame_head_len(second: u8) -> usize {
    let prefix = match second & 0x7f {
        126 => 4,
        127 => 10,
        _ => 2,
    };
    prefix + if second & 0x80 != 0 { 4 } else { 0 }
}

fn frame_len(head: &[u8]) -> Option<u64> {
    match head[1] & 0x7f {
        126 => {
            let n = u16::from_be_bytes(head[2..4].try_into().ok()?);
            (n >= 126).then_some(u64::from(n))
        }
        127 => {
            let n = u64::from_be_bytes(head[2..10].try_into().ok()?);
            (65536..1 << 63).contains(&n).then_some(n)
        }
        n => Some(u64::from(n)),
    }
}

pub(super) fn mask(head: &[u8], body: &mut [u8]) -> Result<()> {
    ensure!(
        head.len() >= 6
            && head[0] == 0x81
            && head[1] & 0x80 != 0
            && head.len() == frame_head_len(head[1])
            && body.len() <= MAX_BODY
            && frame_len(head) == Some(body.len() as u64),
        "invalid masked text frame"
    );
    let key: [u8; 4] = head[head.len() - 4..].try_into()?;
    let (words, tail) = body.as_chunks_mut::<4>();
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ u32::from_ne_bytes(key)).to_ne_bytes();
    }
    for (byte, k) in tail.iter_mut().zip(key) {
        *byte ^= k;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
