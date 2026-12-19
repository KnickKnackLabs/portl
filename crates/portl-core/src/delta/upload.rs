use std::io;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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
const HTTP_PREFIXES: &[&[u8]] = &[
    b"POST /",
    b"GET /",
    b"HEAD /",
    b"OPTIONS /",
    b"OPTIONS * ",
    b"DELETE /",
];

pub(super) enum Upload {
    Raw(Bytes),
    PlainHttp {
        head: Bytes,
    },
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
    upgrade: Option<UpgradeObserver>,
    // Stream unsupported frames and timed-out bodies only to their known end.
    raw_left: u64,
}

impl<R: AsyncRead + Unpin> UploadReader<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            mode: Mode::Http,
            pending: BytesMut::new(),
            body: BytesMut::new(),
            upgrade: None,
            raw_left: 0,
        }
    }

    pub(super) fn with_upgrade(mut self, upgrade: UpgradeObserver) -> Self {
        self.upgrade = Some(upgrade);
        self
    }

    pub(super) async fn next(&mut self) -> Result<Option<Upload>> {
        if self.raw_left != 0 && !self.body.is_empty() {
            // Release the original allocation even if only a few bytes were
            // received before timeout and the peer now stalls indefinitely.
            let chunk = if self.body.len() > RAW_CHUNK {
                self.body.split_to(RAW_CHUNK)
            } else {
                mem::take(&mut self.body)
            };
            self.raw_left -= chunk.len() as u64;
            return Ok(Some(Upload::Raw(chunk.freeze())));
        }
        let raw = self.raw_left != 0 || matches!(self.mode, Mode::Raw);
        let limit = if self.raw_left != 0 {
            usize::try_from(self.raw_left)
                .unwrap_or(usize::MAX)
                .min(RAW_CHUNK)
        } else if raw {
            RAW_CHUNK
        } else {
            PREFETCH
        };
        // Don't prefetch the next request while draining a known-length body.
        if self.pending.is_empty() && !self.read_more(limit).await? {
            return Ok(None);
        }
        if raw {
            return Ok(Some(self.raw()));
        }
        if matches!(self.mode, Mode::Ws { .. })
            && let Some(observer) = self.upgrade.take()
            && let Err(reason) = observer.finish()
        {
            return Ok(Some(self.passthrough(reason)));
        }
        let n = match timeout(PREFIX_WAIT, self.header_len()).await {
            Ok(Ok(Some(n))) => n,
            Ok(Ok(None)) => return Ok(Some(self.passthrough("unknown_prefix"))),
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => return Ok(Some(self.passthrough("prefix_timeout"))),
        };
        let (len, scope) = match self.mode {
            Mode::Http => match classify(&self.pending[..n], true) {
                Some(Http::Upgrade { offered }) => return Ok(Some(self.upgrade_head(n, offered))),
                Some(Http::Plain) if self.pending.len() == n => {
                    return Ok(Some(Upload::PlainHttp {
                        head: mem::take(&mut self.pending).freeze(),
                    }));
                }
                // Bytes beyond this request could belong to a pipeline. Don't guess.
                Some(Http::Post { len, scope }) if self.pending.len() <= n + len => (len, scope),
                Some(_) => return Ok(Some(self.passthrough("http_surplus"))),
                None => return Ok(Some(self.passthrough("unsupported_http"))),
            },
            Mode::Ws { fragmented } => {
                let Some(len) = frame_len(&self.pending[..n]) else {
                    return Ok(Some(self.passthrough("invalid_ws_length")));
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
                        return Ok(Some(self.passthrough("invalid_ws_frame")));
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
        self.message(n, len, scope).await
    }

    fn upgrade_head(&mut self, n: usize, offered: bool) -> Upload {
        if offered {
            let Some(observer) = &self.upgrade else {
                return self.passthrough("ws_unobserved");
            };
            if self.pending.len() != n {
                return self.passthrough("ws_early_data");
            }
            observer.arm();
        } else {
            self.upgrade = None;
        }
        self.mode = Mode::Ws { fragmented: false };
        Upload::Raw(self.pending.split_to(n).freeze())
    }

    async fn message(
        &mut self,
        n: usize,
        len: usize,
        scope: Option<[u8; 32]>,
    ) -> Result<Option<Upload>> {
        self.read_body(n, len).await?;
        let head = self.pending.split_to(n).freeze();
        if self.body.len() < len {
            // Timeout or EOF. The body includes every byte prefetched after head.
            self.pending = BytesMut::new();
            self.raw_left = len as u64;
            if self.body.is_empty() {
                self.body = BytesMut::new();
            }
            return Ok(Some(Upload::Raw(head)));
        }
        let mut body = mem::take(&mut self.body);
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
                    if !HTTP_PREFIXES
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

    fn passthrough(&mut self, reason: &'static str) -> Upload {
        tracing::info!(target: "portl_delta", event = "portl.delta.raw", reason);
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
    Plain,
    Upgrade { offered: bool },
    Post { len: usize, scope: Option<[u8; 32]> },
}

pub(super) fn valid_http(head: &[u8], len: usize) -> bool {
    matches!(classify(head, false), Some(Http::Post { len: n, .. }) if n == len)
}

pub(super) fn valid_plain_http(head: &[u8], len: usize) -> bool {
    if len == 0 {
        matches!(classify(head, false), Some(Http::Plain))
    } else {
        valid_http(head, len)
    }
}

fn named(name: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| name.eq_ignore_ascii_case(s))
}

fn complete_head(head: &[u8]) -> bool {
    // httparse also accepts leading blank lines and bare LF. Neither is safe
    // when a downstream parser could disagree on the message boundary.
    head.len() <= MAX_HEAD
        && head.ends_with(b"\r\n\r\n")
        && head
            .split_inclusive(|&b| b == b'\n')
            .all(|line| line.ends_with(b"\r\n"))
}

fn unique_headers(headers: &mut [Header<'_>]) -> bool {
    // Sort the parser's references, never the wire bytes. This also establishes
    // a canonical order for the scope without allocating a second header list.
    headers.sort_unstable_by(|a, b| {
        a.name
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(b.name.bytes().map(|b| b.to_ascii_lowercase()))
    });
    headers
        .windows(2)
        .all(|pair| !pair[0].name.eq_ignore_ascii_case(pair[1].name))
}

fn header<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value)
}

fn upgrade_connection(connection: &[u8]) -> bool {
    let mut upgrade = false;
    let mut keep_alive = false;
    for token in connection.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
        if !upgrade && token.eq_ignore_ascii_case(b"upgrade") {
            upgrade = true;
        } else if !keep_alive && token.eq_ignore_ascii_case(b"keep-alive") {
            keep_alive = true;
        } else {
            return false;
        }
    }
    upgrade
}

fn classify(head: &[u8], with_scope: bool) -> Option<Http> {
    if !HTTP_PREFIXES.iter().any(|p| head.starts_with(p)) || !complete_head(head) {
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
    let headers = req.headers;
    // Only known identity fields may contain '_': never normalize aliases of
    // framing, encoding or upgrade fields into a different interpretation.
    if !unique_headers(headers)
        || headers.iter().any(|h| {
            (h.name.contains('_') && !named(h.name, &["session_id", "conversation_id"]))
                || named(h.name, &["expect", "transfer-encoding", "te", "trailer"])
        })
    {
        return None;
    }
    let get = |name: &str| header(headers, name);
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
    let extensions = get("sec-websocket-extensions");
    if let Some(upgrade) = get("upgrade") {
        return (req.method == Some("GET")
            && upgrade_connection(connection?)
            && length.is_none_or(|v| v == b"0")
            && upgrade.eq_ignore_ascii_case(b"websocket")
            && extensions.is_none_or(|v| !v.is_empty())
            && get("sec-websocket-version")? == b"13"
            && BASE64_STANDARD
                .decode_slice(get("sec-websocket-key")?, &mut [0; 18])
                .ok()?
                == 16)
            .then_some(Http::Upgrade {
                offered: extensions.is_some(),
            });
    }
    if extensions.is_some()
        || connection.is_some_and(|v| {
            !v.eq_ignore_ascii_case(b"close") && !v.eq_ignore_ascii_case(b"keep-alive")
        })
    {
        return None;
    }
    if req.method != Some("POST") {
        return length.is_none_or(|v| v == b"0").then_some(Http::Plain);
    }
    let length = length?;
    if length == b"0" {
        return Some(Http::Plain);
    }
    if !json_type(get("content-type")?)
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
    // Only omit validated framing, tracing and per-turn transport metadata.
    let mut digest = Sha256::new();
    let mut field = |value: &[u8], lowercase: bool| {
        digest.update(value.len().to_be_bytes());
        if lowercase {
            let mut buf = [0; 128];
            for chunk in value.chunks(buf.len()) {
                let part = &mut buf[..chunk.len()];
                part.copy_from_slice(chunk);
                part.make_ascii_lowercase();
                digest.update(part);
            }
        } else {
            digest.update(value);
        }
    };
    field(b"POST", false);
    field(path.as_bytes(), false);
    for h in headers {
        if !named(
            h.name,
            &[
                "content-length",
                "connection",
                "date",
                "idempotency-key",
                "x-idempotency-key",
                "x-stainless-retry-count",
                "x-codex-turn-state",
                "x-codex-turn-metadata",
                "traceparent",
                "tracestate",
                "x-request-id",
                "x-client-request-id",
            ],
        ) {
            field(h.name.as_bytes(), true);
            field(h.value, false);
        }
    }
    Some(digest.finalize().into())
}

// The reply path is also called for disabled HTTP history. Stay inert outside
// the one bounded response head following an extension offer.
#[derive(Clone, Default)]
pub(super) struct UpgradeObserver(Arc<UpgradeState>);

#[derive(Default)]
struct UpgradeState {
    watching: AtomicBool,
    response: Mutex<UpgradeResponse>,
}

#[derive(Default)]
struct UpgradeResponse {
    head: BytesMut,
    decision: Option<Result<(), &'static str>>,
}

impl UpgradeObserver {
    fn arm(&self) {
        self.0.watching.store(true, Ordering::Release);
    }

    pub(super) fn observe(&self, bytes: &[u8]) {
        if !self.0.watching.load(Ordering::Acquire) {
            return;
        }
        let mut response = self.0.response.lock().expect("upgrade mutex poisoned");
        if !self.0.watching.load(Ordering::Acquire) {
            return;
        }
        let head = &mut response.head;
        let start = head.len().saturating_sub(3);
        head.extend_from_slice(&bytes[..bytes.len().min(MAX_HEAD - head.len())]);
        let decision = if let Some(end) = head[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            extension_declined(&head[..start + end + 4])
        } else if head.len() == MAX_HEAD {
            Err("ws_invalid_response")
        } else {
            return;
        };
        response.head = BytesMut::new();
        response.decision = Some(decision);
        self.0.watching.store(false, Ordering::Release);
    }

    // First client byte after the offer: never stall the stream to wait for
    // confirmation or try to find another frame boundary after early data.
    fn finish(&self) -> Result<(), &'static str> {
        let mut response = self.0.response.lock().expect("upgrade mutex poisoned");
        self.0.watching.store(false, Ordering::Release);
        mem::take(&mut *response)
            .decision
            .unwrap_or(Err("ws_unconfirmed"))
    }
}

fn extension_declined(head: &[u8]) -> Result<(), &'static str> {
    let mut slots = [httparse::EMPTY_HEADER; 96];
    let mut reply = httparse::Response::new(&mut slots);
    if !head.starts_with(b"HTTP/1.1 101 ")
        || !complete_head(head)
        || reply.parse(head) != Ok(Status::Complete(head.len()))
        || reply.version != Some(1)
        || reply.code != Some(101)
        || !unique_headers(reply.headers)
        || reply.headers.iter().any(|h| {
            h.name.contains('_')
                || named(
                    h.name,
                    &["transfer-encoding", "content-length", "te", "trailer"],
                )
        })
    {
        return Err("ws_invalid_response");
    }
    let get = |name: &str| header(reply.headers, name);
    if get("sec-websocket-extensions").is_some() {
        return Err("ws_extension");
    }
    if !get("connection").is_some_and(upgrade_connection)
        || !get("upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"websocket"))
        || !get("sec-websocket-accept")
            .is_some_and(|v| BASE64_STANDARD.decode_slice(v, &mut [0; 21]) == Ok(20))
    {
        return Err("ws_invalid_response");
    }
    Ok(())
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
