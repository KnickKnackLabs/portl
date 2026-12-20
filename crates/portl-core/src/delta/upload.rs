use std::io;
use std::mem;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use httparse::{Header, Request, Status};
use sha1::{Digest as _, Sha1};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use super::{MAX_BODY, MAX_HEAD, Version, response::sensitive};

const PREFETCH: usize = 8 * 1024;
const RAW_CHUNK: usize = 64 * 1024;
// Absolute budgets, not idle timers: a slow trickle must not hold up a TCP peer.
const PREFIX_WAIT: Duration = Duration::from_millis(100);
const BODY_WAIT: Duration = Duration::from_millis(250);
const MASKED_WAIT: Duration = Duration::from_millis(8);
pub(super) const MIN_MASKED: usize = 16 * 1024;
pub(super) const MAX_MASKED: usize = 256 * 1024;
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
    Masked {
        head: Bytes,
        body: Bytes,
    },
}

enum Payload {
    Http(Option<[u8; 32]>),
    Ws,
    Masked,
}

#[derive(Clone, Copy)]
enum Mode {
    Http,
    Ws {
        fragmented: bool,
        negotiated: Negotiated,
    },
    Raw,
}

pub(super) struct UploadReader<R> {
    reader: R,
    version: Version,
    mode: Mode,
    pending: BytesMut,
    body: BytesMut,
    upgrade: Option<UpgradeObserver>,
    // Drain opaque bodies and frames only to their known end.
    raw_left: u64,
}

impl<R: AsyncRead + Unpin> UploadReader<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            version: Version::V2,
            mode: Mode::Http,
            pending: BytesMut::new(),
            body: BytesMut::new(),
            upgrade: None,
            raw_left: 0,
        }
    }

    pub(super) fn with_version(mut self, version: Version) -> Self {
        self.version = version;
        self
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
        {
            match observer.finish() {
                Some(Negotiated::Plain) => {}
                Some(negotiated @ Negotiated::Pmd { .. }) if self.version == Version::V3 => {
                    self.mode = Mode::Ws {
                        fragmented: false,
                        negotiated,
                    };
                }
                Some(_) => return Ok(Some(self.passthrough("ws_unsupported"))),
                None => return Ok(Some(self.passthrough("ws_unconfirmed"))),
            }
        }
        let n = match timeout(PREFIX_WAIT, self.header_len()).await {
            Ok(Ok(Some(n))) => n,
            Ok(Ok(None)) => return Ok(Some(self.passthrough("unknown_prefix"))),
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => return Ok(Some(self.passthrough("prefix_timeout"))),
        };
        match self.mode {
            Mode::Http => match classify(&self.pending[..n], self.version, true) {
                Some(Http::Upgrade(switch)) => Ok(Some(self.upgrade_head(n, switch))),
                Some(Http::Plain) if self.pending.len() == n => Ok(Some(Upload::PlainHttp {
                    head: mem::take(&mut self.pending).freeze(),
                })),
                // Bytes beyond this request could belong to a pipeline. Don't guess.
                Some(Http::Post { len, scope }) if self.pending.len() <= n + len => {
                    self.message(n, len, Payload::Http(scope)).await
                }
                Some(Http::StreamedPost(len)) if (self.pending.len() - n) as u64 <= len => {
                    // The exact head is one R record. Leave any prefetched body
                    // bytes in pending and limit all subsequent reads to its end.
                    self.raw_left = len;
                    Ok(Some(Upload::Raw(self.pending.split_to(n).freeze())))
                }
                Some(_) => Ok(Some(self.passthrough("http_surplus"))),
                None => Ok(Some(self.passthrough("unsupported_http"))),
            },
            Mode::Ws {
                fragmented,
                negotiated,
            } => self.frame(n, fragmented, negotiated).await,
            Mode::Raw => unreachable!(),
        }
    }

    fn upgrade_head(&mut self, n: usize, switch: Switch) -> Upload {
        // v2 historically recognizes an extension-free request without a reply.
        if self.version == Version::V3 || switch.offered.is_some() {
            let Some(observer) = &self.upgrade else {
                return self.passthrough("ws_unobserved");
            };
            if self.pending.len() != n {
                return self.passthrough("ws_early_data");
            }
            observer.arm(switch);
        } else {
            self.upgrade = None;
        }
        self.mode = Mode::Ws {
            fragmented: false,
            negotiated: Negotiated::Plain,
        };
        Upload::Raw(self.pending.split_to(n).freeze())
    }

    async fn frame(
        &mut self,
        n: usize,
        fragmented: bool,
        negotiated: Negotiated,
    ) -> Result<Option<Upload>> {
        let Some(len) = frame_len(&self.pending[..n]) else {
            return Ok(Some(self.passthrough("invalid_ws_length")));
        };
        let first = self.pending[0];
        let masked = self.pending[1] & 0x80 != 0;
        let opcode = first & 0x0f;
        let fin = first & 0x80 != 0;
        // PMD permits RSV1 only on the first data frame of a message. Control
        // frames can interrupt a fragment chain but never change its state.
        if (!masked && self.version == Version::V3)
            || first & 0x30 != 0
            || (first & 0x40 != 0
                && !(matches!(negotiated, Negotiated::Pmd { .. }) && matches!(opcode, 1 | 2)))
            || !matches!(opcode, 0..=2 | 8..=10)
            || (opcode >= 8 && (!fin || len > 125))
            || (opcode == 8 && len == 1)
            || (opcode < 8 && (opcode == 0) != fragmented)
        {
            return Ok(Some(self.passthrough("invalid_ws_frame")));
        }
        if opcode < 8 {
            self.mode = Mode::Ws {
                fragmented: !fin,
                negotiated,
            };
        }
        if masked && first == 0x81 && len <= MAX_BODY as u64 {
            return self.message(n, usize::try_from(len)?, Payload::Ws).await;
        }
        if first == 0xc1
            && negotiated
                == (Negotiated::Pmd {
                    client_no_context_takeover: true,
                })
            && (MIN_MASKED as u64..=MAX_MASKED as u64).contains(&len)
        {
            return self
                .message(n, usize::try_from(len)?, Payload::Masked)
                .await;
        }
        self.raw_left = n as u64 + len;
        Ok(Some(self.raw()))
    }

    async fn message(&mut self, n: usize, len: usize, payload: Payload) -> Result<Option<Upload>> {
        let wait = if matches!(payload, Payload::Masked) {
            MASKED_WAIT
        } else {
            BODY_WAIT
        };
        self.read_body(n, len, wait).await?;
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
        if let Payload::Http(scope) = payload {
            // No pipeline was prefetched. Release the header allocation, even
            // if this reader now waits indefinitely for the next request.
            self.pending = BytesMut::new();
            return Ok(Some(Upload::Http {
                head,
                body: body.freeze(),
                scope,
            }));
        }
        self.pending.advance(len.min(self.pending.len()));
        Ok(Some(if matches!(payload, Payload::Masked) {
            mask_pmd(&head, &mut body)?;
            Upload::Masked {
                head,
                body: body.freeze(),
            }
        } else {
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

    async fn read_body(&mut self, n: usize, len: usize, wait: Duration) -> io::Result<()> {
        // An anchor can outlive the TCP connection. Never give it a slice whose
        // allocation also contains credentials, a mask, or a subsequent request.
        if self.body.is_empty() {
            self.body.reserve(len);
            self.body
                .extend_from_slice(&self.pending[n..self.pending.len().min(n + len)]);
        }
        if self.body.len() < len {
            timeout(wait, async {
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
    Upgrade(Switch),
    Post { len: usize, scope: Option<[u8; 32]> },
    StreamedPost(u64),
}

// A regular JSON POST also uses this wire shape on a body timeout or EOF.
pub(super) fn streamed_post_len(head: &[u8]) -> Option<u64> {
    if !head.starts_with(b"POST /") {
        return None;
    }
    match classify(head, Version::V3, false)? {
        Http::Post { len, .. } => Some(len as u64),
        Http::StreamedPost(len) => Some(len),
        _ => None,
    }
}

// Structured HTTP records keep the same eligibility and caps in both versions.
// Use the client's single parse to derive a scope only for tracked records.
pub(super) fn valid_http(head: &[u8], len: usize, tracked: bool) -> Result<Option<[u8; 32]>> {
    match classify(head, Version::V2, tracked) {
        Some(Http::Post { len: n, scope }) if n == len => Ok(scope),
        _ => bail!("invalid HTTP head"),
    }
}

pub(super) fn valid_plain_http(head: &[u8], len: usize) -> bool {
    match classify(head, Version::V2, false) {
        Some(Http::Plain) => len == 0,
        Some(Http::Post { len: n, .. }) => n == len,
        _ => false,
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

fn unique_headers(headers: &mut [Header<'_>], repeatable: impl Fn(&str) -> bool) -> bool {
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
        .all(|pair| !pair[0].name.eq_ignore_ascii_case(pair[1].name) || repeatable(pair[0].name))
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

fn classify(head: &[u8], version: Version, with_scope: bool) -> Option<Http> {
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
    if !unique_headers(headers, |_| false)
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
    {
        return None;
    }
    let encoding = get("content-encoding").filter(|v| !v.eq_ignore_ascii_case(b"identity"));
    if let Some(value) = encoding
        && (version != Version::V3
            || req.method != Some("POST")
            || !value.split(|&b| b == b',').all(|v| token(v.trim_ascii())))
    {
        return None;
    }
    let length = get("content-length");
    let connection = get("connection");
    let extensions = get("sec-websocket-extensions");
    if let Some(upgrade) = get("upgrade") {
        if req.method != Some("GET")
            || !upgrade_connection(connection?)
            || length.is_some_and(|v| v != b"0")
            || !upgrade.eq_ignore_ascii_case(b"websocket")
            || get("sec-websocket-version")? != b"13"
            || get("sec-websocket-accept").is_some()
        {
            return None;
        }
        return Switch::new(headers, version).map(Http::Upgrade);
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
        return encoding.is_none().then_some(Http::Plain);
    }
    if length.starts_with(b"0") || !length.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let len = str::from_utf8(length).ok()?.parse::<u64>().ok()?;
    if len > MAX_BODY as u64 || encoding.is_some() || !get("content-type").is_some_and(json_type) {
        return (version == Version::V3).then_some(Http::StreamedPost(len));
    }
    let len = usize::try_from(len).ok()?;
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

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum Negotiated {
    Plain,
    Pmd { client_no_context_takeover: bool },
    Unsupported,
}

#[derive(Default)]
struct Deflate {
    server_no_context_takeover: bool,
    client_no_context_takeover: bool,
    server_max_window_bits: Option<u8>,
    client_max_window_bits: Option<u8>,
}

impl Deflate {
    fn accepts(&self, reply: &Self) -> bool {
        // RFC 7692 §7.1: the client's own limits are hints. The server may
        // impose no-context in either direction, but may not negotiate a
        // client window unless the client offered that capability.
        (!self.server_no_context_takeover || reply.server_no_context_takeover)
            && self.server_max_window_bits.is_none_or(|limit| {
                reply
                    .server_max_window_bits
                    .is_some_and(|bits| bits <= limit)
            })
            && (reply.client_max_window_bits.is_none() || self.client_max_window_bits.is_some())
    }
}

enum Extension {
    Pmd(Deflate),
    Other,
}

fn token(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

fn window_bits(value: &[u8]) -> Option<u8> {
    match value {
        [n @ b'8'..=b'9'] => Some(n - b'0'),
        [b'1', n @ b'0'..=b'5'] => Some(10 + (n - b'0')),
        _ => None,
    }
}

// Parse one extension, not a list. A comma in a response is never valid
// here. Quoted parameter values must also be tokens; decline escapes.
fn extension(value: &[u8], offer: bool) -> Option<Extension> {
    let mut parts = value.split(|&b| b == b';').map(<[u8]>::trim_ascii);
    let name = parts.next()?;
    if !token(name) {
        return None;
    }
    let pmd = name == b"permessage-deflate";
    let mut params = Deflate::default();
    for part in parts {
        let mut pair = part.splitn(2, |&b| b == b'=').map(<[u8]>::trim_ascii);
        let key = pair.next()?;
        let value = pair.next().map(|v| match v {
            [b'"', inner @ .., b'"'] => inner,
            _ => v,
        });
        if !token(key) || value.is_some_and(|v| !token(v)) {
            return None;
        }
        if !pmd {
            continue;
        }
        match (key, value) {
            (b"server_no_context_takeover", None) if !params.server_no_context_takeover => {
                params.server_no_context_takeover = true;
            }
            (b"client_no_context_takeover", None) if !params.client_no_context_takeover => {
                params.client_no_context_takeover = true;
            }
            (b"server_max_window_bits", Some(v)) if params.server_max_window_bits.is_none() => {
                params.server_max_window_bits = Some(window_bits(v)?);
            }
            (b"client_max_window_bits", v) if params.client_max_window_bits.is_none() => {
                params.client_max_window_bits = Some(match v {
                    Some(v) => window_bits(v)?,
                    None if offer => 15,
                    None => return None,
                });
            }
            _ => return None,
        }
    }
    Some(if pmd {
        Extension::Pmd(params)
    } else {
        Extension::Other
    })
}

pub(super) struct Switch {
    version: Version,
    accept: [u8; 28],
    offered: Option<Vec<Deflate>>,
    protocols: Vec<[u8; 32]>,
    head: BytesMut,
}

pub(super) fn upgrade_request(head: &[u8]) -> Option<Switch> {
    if !head.starts_with(b"GET /") {
        return None;
    }
    match classify(head, Version::V3, false)? {
        Http::Upgrade(switch) => Some(switch),
        _ => None,
    }
}

impl Switch {
    fn new(headers: &[Header<'_>], version: Version) -> Option<Self> {
        let key = header(headers, "sec-websocket-key")?;
        if BASE64_STANDARD.decode_slice(key, &mut [0; 18]) != Ok(16) {
            return None;
        }
        // RFC 6455 §4.2.2 hashes the encoded key, not its decoded bytes.
        let digest = Sha1::new()
            .chain_update(key)
            .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
            .finalize();
        let mut accept = [0; 28];
        BASE64_STANDARD.encode_slice(digest, &mut accept).ok()?;
        let offered = if let Some(list) = header(headers, "sec-websocket-extensions") {
            let mut offers = Vec::new();
            for entry in list.split(|&b| b == b',') {
                if let Extension::Pmd(params) = extension(entry, true)? {
                    offers.push(params);
                }
            }
            Some(offers)
        } else {
            None
        };
        // Subprotocol offers can contain credentials. Retain only a bounded
        // set of fingerprints to verify a case-sensitive selection.
        let mut protocols = Vec::new();
        if let Some(list) = header(headers, "sec-websocket-protocol") {
            for name in list.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
                if protocols.len() == 32 || !token(name) {
                    return None;
                }
                let digest = Sha256::digest(name).into();
                if protocols.contains(&digest) {
                    return None;
                }
                protocols.push(digest);
            }
        }
        Some(Self {
            version,
            accept,
            offered,
            protocols,
            head: BytesMut::new(),
        })
    }

    // The returned offset is in this read. Never copy a coalesced frame or
    // rescan the buffered prefix when the handshake arrives byte by byte.
    pub(super) fn observe(&mut self, bytes: &[u8]) -> Option<(usize, Negotiated)> {
        const END: &[u8] = b"\r\n\r\n";
        let remaining = MAX_HEAD - self.head.len();
        let bytes = &bytes[..bytes.len().min(remaining)];
        let boundary = (1..4)
            .find(|&n| self.head.ends_with(&END[..4 - n]) && bytes.starts_with(&END[4 - n..]));
        let Some(end) = boundary.or_else(|| bytes.windows(4).position(|w| w == END).map(|i| i + 4))
        else {
            if bytes.len() == remaining {
                return Some((remaining, Negotiated::Unsupported));
            }
            self.head.extend_from_slice(bytes);
            return None;
        };
        let mut head = &bytes[..end];
        if !self.head.is_empty() {
            self.head.extend_from_slice(head);
            head = &self.head;
        }
        Some((end, self.negotiate(head).unwrap_or(Negotiated::Unsupported)))
    }

    fn negotiate(&self, head: &[u8]) -> Option<Negotiated> {
        let mut slots = [httparse::EMPTY_HEADER; 96];
        let mut reply = httparse::Response::new(&mut slots);
        // Proxies may append metadata such as Via or Vary. Never merge
        // negotiation fields; framing and sensitive fields are forbidden below.
        let repeatable = |name: &str| {
            self.version == Version::V3
                && !named(name, &["connection", "upgrade", "host"])
                && !name
                    .get(.."sec-websocket-".len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sec-websocket-"))
        };
        if !head.starts_with(b"HTTP/1.1 101 ")
            || !complete_head(head)
            || reply.parse(head).ok()? != Status::Complete(head.len())
            || reply.version != Some(1)
            || reply.code != Some(101)
            || !unique_headers(reply.headers, repeatable)
            || reply.headers.iter().any(|h| {
                h.name.contains('_')
                    || sensitive(h.name)
                    || named(
                        h.name,
                        &[
                            "transfer-encoding",
                            "content-length",
                            "te",
                            "trailer",
                            "content-encoding",
                            "content-range",
                            "sec-websocket-version",
                        ],
                    )
            })
        {
            return None;
        }
        let get = |name: &str| header(reply.headers, name);
        if !upgrade_connection(get("connection")?)
            || !get("upgrade")?.eq_ignore_ascii_case(b"websocket")
            || get("sec-websocket-accept")? != self.accept
            || get("sec-websocket-protocol")
                .map(<[u8]>::trim_ascii)
                .is_some_and(|name| !self.protocols.contains(&Sha256::digest(name).into()))
        {
            return None;
        }
        let Some(value) = get("sec-websocket-extensions") else {
            return Some(Negotiated::Plain);
        };
        let Extension::Pmd(params) = extension(value, false)? else {
            return None;
        };
        if !self
            .offered
            .as_ref()?
            .iter()
            .any(|offer| offer.accepts(&params))
        {
            return None;
        }
        Some(Negotiated::Pmd {
            client_no_context_takeover: params.client_no_context_takeover,
        })
    }
}

// The reply path is also called for disabled HTTP history. Stay inert
// outside the single bounded upgrade response.
#[derive(Clone, Default)]
pub(super) struct UpgradeObserver(Arc<UpgradeState>);

#[derive(Default)]
struct UpgradeState {
    watching: AtomicBool,
    response: Mutex<UpgradeResponse>,
}

#[derive(Default)]
enum UpgradeResponse {
    #[default]
    Idle,
    Watching(Switch),
    Ready(Negotiated),
}

impl UpgradeObserver {
    pub(super) fn arm(&self, switch: Switch) {
        *self.0.response.lock().expect("upgrade mutex poisoned") =
            UpgradeResponse::Watching(switch);
        self.0.watching.store(true, Ordering::Release);
    }

    pub(super) fn allows_masked(&self) -> bool {
        matches!(
            *self.0.response.lock().expect("upgrade mutex poisoned"),
            UpgradeResponse::Ready(Negotiated::Pmd {
                client_no_context_takeover: true
            })
        )
    }

    pub(super) fn observe(&self, bytes: &[u8]) -> Option<(usize, Negotiated)> {
        if !self.0.watching.load(Ordering::Acquire) {
            return None;
        }
        let mut response = self.0.response.lock().expect("upgrade mutex poisoned");
        let UpgradeResponse::Watching(switch) = &mut *response else {
            return None;
        };
        let (end, negotiated) = switch.observe(bytes)?;
        *response = UpgradeResponse::Ready(negotiated);
        self.0.watching.store(false, Ordering::Release);
        Some((end, negotiated))
    }

    // First client byte after the offer: never stall the stream to wait for
    // confirmation or try to find another frame boundary after early data.
    fn finish(&self) -> Option<Negotiated> {
        let mut response = self.0.response.lock().expect("upgrade mutex poisoned");
        self.0.watching.store(false, Ordering::Release);
        match mem::take(&mut *response) {
            UpgradeResponse::Ready(negotiated) => Some(negotiated),
            _ => None,
        }
    }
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
    mask_frame(head, body, 0x81, 0..=MAX_BODY)
}

pub(super) fn mask_pmd(head: &[u8], body: &mut [u8]) -> Result<()> {
    mask_frame(head, body, 0xc1, MIN_MASKED..=MAX_MASKED)
}

fn mask_frame(
    head: &[u8],
    body: &mut [u8],
    first: u8,
    limits: RangeInclusive<usize>,
) -> Result<()> {
    ensure!(
        head.len() >= 6
            && head[0] == first
            && head[1] & 0x80 != 0
            && head.len() == frame_head_len(head[1])
            && limits.contains(&body.len())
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
