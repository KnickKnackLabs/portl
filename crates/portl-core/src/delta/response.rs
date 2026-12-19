//! Passive HTTP/1 observer. Framing is for history eligibility only, never forwarding.

use std::collections::VecDeque;

use bytes::Bytes;

use super::{MAX_HEAD, MAX_REPLY};

pub(super) enum Outcome {
    Pending,
    Complete(Bytes),
    // Commit the same first response as for a split read, but stop tracking the stream.
    CompleteWithSurplus(Bytes),
    // A known boundary, but neither the request nor reply may be published.
    Discard { surplus: bool },
    Unsupported,
}

enum Capture {
    Body,
    RequestOnly,
    Discard,
}

#[derive(Clone, Copy)]
enum Phase {
    Head { head_only: bool },
    Length(u64),
    Size,
    Chunk(u64),
    ChunkCr,
    ChunkLf,
    Trailers,
    Done,
}

pub(super) struct Response {
    phase: Phase,
    capture: Capture,
    meta: Vec<u8>,
    tail: VecDeque<u8>,
}

impl Response {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Head { head_only: false },
            capture: Capture::Body,
            meta: Vec::new(),
            tail: VecDeque::new(),
        }
    }

    pub(super) fn skipping(head_only: bool) -> Self {
        Self {
            phase: Phase::Head { head_only },
            capture: Capture::Discard,
            ..Self::new()
        }
    }

    pub(super) fn feed(&mut self, bytes: &[u8]) -> Outcome {
        if matches!(self.phase, Phase::Done) {
            return Outcome::Unsupported;
        }
        let Some(surplus) = self.consume(bytes) else {
            self.phase = Phase::Done;
            self.tail = VecDeque::new();
            return Outcome::Unsupported;
        };
        if !matches!(self.phase, Phase::Done) {
            return Outcome::Pending;
        }
        let surplus = surplus != 0;
        let tail = std::mem::take(&mut self.tail);
        let reply = match self.capture {
            Capture::Body => Vec::from(tail).into(),
            Capture::RequestOnly => Bytes::new(),
            Capture::Discard => return Outcome::Discard { surplus },
        };
        if surplus {
            Outcome::CompleteWithSurplus(reply)
        } else {
            Outcome::Complete(reply)
        }
    }

    fn consume(&mut self, mut bytes: &[u8]) -> Option<usize> {
        while !bytes.is_empty() {
            self.phase = match self.phase {
                Phase::Length(left) | Phase::Chunk(left) => {
                    let n = bytes.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    if matches!(self.capture, Capture::Body) {
                        self.append(&bytes[..n]);
                    }
                    bytes = &bytes[n..];
                    let left = left - n as u64;
                    match (matches!(self.phase, Phase::Chunk(_)), left) {
                        (true, 0) => Phase::ChunkCr,
                        (true, _) => Phase::Chunk(left),
                        (false, 0) => Phase::Done,
                        (false, _) => Phase::Length(left),
                    }
                }
                Phase::ChunkCr => {
                    bytes = bytes.strip_prefix(b"\r")?;
                    Phase::ChunkLf
                }
                Phase::ChunkLf => {
                    bytes = bytes.strip_prefix(b"\n")?;
                    Phase::Size
                }
                Phase::Done => break,
                phase => {
                    if !self.collect(&mut bytes)? {
                        break;
                    }
                    let next = match phase {
                        Phase::Head { head_only } => {
                            framing(&self.meta, head_only, &mut self.capture)?
                        }
                        Phase::Size => chunk_size(&self.meta[..self.meta.len() - 2])?,
                        Phase::Trailers if valid_trailers(&self.meta, &mut self.capture) => {
                            Phase::Done
                        }
                        _ => return None,
                    };
                    self.meta.clear();
                    next
                }
            };
        }
        Some(bytes.len())
    }

    // Scan each byte once, including when CR and LF arrive in different reads.
    // Only call httparse on a complete block, never repeatedly on partial headers.
    fn collect(&mut self, bytes: &mut &[u8]) -> Option<bool> {
        while let Some((&byte, rest)) = bytes.split_first() {
            *bytes = rest;
            if (self.meta.last() == Some(&b'\r')) != (byte == b'\n') {
                return None;
            }
            self.meta.push(byte);
            if byte == b'\n'
                && (matches!(self.phase, Phase::Size)
                    || self.meta.len() == 2
                    || self.meta.ends_with(b"\r\n\r\n"))
            {
                return Some(true);
            }
            if self.meta.len() == MAX_HEAD {
                return None;
            }
        }
        Some(false)
    }

    fn append(&mut self, data: &[u8]) {
        // Never shift the retained prefix on each tiny SSE write. Linearize just
        // once, on completion; skip even copying the excess of a large read.
        let data = &data[data.len().saturating_sub(MAX_REPLY)..];
        let excess = (self.tail.len() + data.len()).saturating_sub(MAX_REPLY);
        self.tail.drain(..excess);
        let needed = self.tail.len() + data.len();
        if needed > self.tail.capacity() {
            self.tail
                .reserve_exact(needed.next_power_of_two() - self.tail.len());
        }
        self.tail.extend(data);
    }
}

fn framing(head: &[u8], head_only: bool, capture: &mut Capture) -> Option<Phase> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(head).ok()? != httparse::Status::Complete(head.len())
        || head.get(12) != Some(&b' ')
        || !matches!(response.code, Some(200..=599))
    {
        return None;
    }
    // Interim and switching responses are not final message boundaries. For
    // final replies, losing eligibility must never short-circuit framing checks.
    let status = response.code?;
    if !matches!(status, 200..=203 | 207..=299) {
        *capture = Capture::Discard;
    }
    let mut body = None;
    let mut typed = false;
    let mut trailers = false;
    for h in response.headers.iter() {
        let name = h.name;
        let value = h.value;
        if sensitive(name) || name.eq_ignore_ascii_case("content-range") {
            *capture = Capture::Discard;
        } else if name.eq_ignore_ascii_case("upgrade") {
            return None;
        } else if name.eq_ignore_ascii_case("content-length") {
            if body.is_some() || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            body = Some(match str::from_utf8(value).ok()?.parse().ok()? {
                0 => Phase::Done,
                n => Phase::Length(n),
            });
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if body.is_some()
                || response.version != Some(1)
                || !value.eq_ignore_ascii_case(b"chunked")
            {
                return None;
            }
            body = Some(Phase::Size);
        } else if name.eq_ignore_ascii_case("content-type") {
            if typed || !supported_type(value) {
                *capture = Capture::Discard;
            }
            typed = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            for coding in value.split(|&b| b == b',') {
                let coding = coding.trim_ascii();
                if !token(coding) {
                    *capture = Capture::Discard;
                } else if !coding.eq_ignore_ascii_case(b"identity")
                    && matches!(capture, Capture::Body)
                {
                    *capture = Capture::RequestOnly;
                }
            }
        } else if name.eq_ignore_ascii_case("trailer") {
            for field in str::from_utf8(value).ok()?.split(',') {
                let field = field.trim_ascii();
                if !token(field.as_bytes()) || !allowed_trailer(field, capture) {
                    return None;
                }
            }
            trailers = true;
        } else if name.eq_ignore_ascii_case("connection")
            && !value.eq_ignore_ascii_case(b"keep-alive")
            && !value.eq_ignore_ascii_case(b"close")
        {
            return None;
        }
    }
    if !typed {
        *capture = Capture::Discard;
    }
    if trailers && !matches!(body, Some(Phase::Size)) {
        return None;
    }
    // HEAD and 304 can describe the corresponding GET representation. Validate
    // that metadata above, but never consume its length or a chunk terminator.
    match status {
        204 if body.is_some() => None,
        204 | 304 => Some(Phase::Done),
        _ if head_only => Some(Phase::Done),
        _ => body,
    }
}

fn is_any(name: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| name.eq_ignore_ascii_case(s))
}

fn sensitive(name: &str) -> bool {
    name.split(['-', '_']).any(|part| {
        is_any(
            part,
            &[
                "auth",
                "authorization",
                "authenticate",
                "authentication",
                "cookie",
                "cookie2",
                "apikey",
                "key",
                "token",
                "session",
                "credential",
                "credentials",
                "secret",
                "password",
            ],
        )
    })
}

fn allowed_trailer(name: &str, capture: &mut Capture) -> bool {
    if sensitive(name) {
        *capture = Capture::Discard;
    }
    !is_any(
        name,
        &[
            "host",
            "connection",
            "upgrade",
            "trailer",
            "transfer-encoding",
            "content-length",
            "content-encoding",
            "content-range",
            "content-type",
        ],
    )
}

fn valid_trailers(block: &[u8], capture: &mut Capture) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    matches!(
        httparse::parse_headers(block, &mut headers),
        Ok(httparse::Status::Complete((n, fields)))
            if n == block.len() && fields.iter().all(|h| allowed_trailer(h.name, capture))
    )
}

fn token(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

fn supported_type(value: &[u8]) -> bool {
    let Ok(value) = str::from_utf8(value) else {
        return false;
    };
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or_default().trim_ascii_end();
    let json = media.split_once('/').is_some_and(|(top, sub)| {
        top.eq_ignore_ascii_case("application")
            && token(sub.as_bytes())
            && !sub.contains('*')
            && (sub.eq_ignore_ascii_case("json")
                || sub.rsplit_once('+').is_some_and(|(prefix, suffix)| {
                    !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
                }))
    });
    if !json && !is_any(media, &["text/plain", "text/event-stream"]) {
        return false;
    }
    let Some(param) = parts.next() else {
        return true;
    };
    parts.next().is_none() && is_any(param.trim_ascii(), &["charset=utf-8", "charset=\"utf-8\""])
}

fn chunk_size(line: &[u8]) -> Option<Phase> {
    let mut parts = line.split(|&b| b == b';');
    let size = parts.next()?;
    if size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    // Only the simple token form of chunk extensions is supported.
    for extension in parts {
        let mut pair = extension.splitn(2, |&b| b == b'=');
        if !token(pair.next()?) || pair.next().is_some_and(|v| !token(v)) {
            return None;
        }
    }
    Some(
        match u64::from_str_radix(str::from_utf8(size).ok()?, 16).ok()? {
            0 => Phase::Trailers,
            n => Phase::Chunk(n),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n";
    const JSON: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";

    fn all_splits(wire: &[u8], body: &[u8]) {
        for split in 0..wire.len() {
            let mut r = Response::new();
            assert!(matches!(r.feed(&wire[..split]), Outcome::Pending));
            if body.is_empty() {
                assert_eq!(r.tail.capacity(), 0);
            }
            assert!(matches!(r.feed(&wire[split..]), Outcome::Complete(b) if b == body));
        }
        let mut r = Response::new();
        for byte in &wire[..wire.len() - 1] {
            assert!(matches!(
                r.feed(std::slice::from_ref(byte)),
                Outcome::Pending
            ));
        }
        assert!(matches!(r.feed(&wire[wire.len() - 1..]), Outcome::Complete(b) if b == body));
    }

    fn discard_splits(wire: &str, start: fn() -> Response) {
        let extra = format!("{wire}extra");
        for end in [wire.len(), extra.len()] {
            for split in 0..wire.len() {
                let mut r = start();
                assert!(matches!(
                    r.feed(&extra.as_bytes()[..split]),
                    Outcome::Pending
                ));
                assert_eq!(r.tail.capacity(), 0);
                assert!(matches!(
                    r.feed(&extra.as_bytes()[split..end]),
                    Outcome::Discard { surplus } if surplus == (end != wire.len())
                ));
            }
        }
    }

    #[test]
    fn exact_length_and_empty_body() {
        all_splits(
            b"HTTP/1.1 200 OK\r\nContent-Type: Application/Problem+JSON; charset=\"utf-8\"\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}",
            b"{}",
        );
        all_splits(
            b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            b"",
        );
    }

    #[test]
    fn sse_strips_framing_extensions_and_trailers() {
        let wire = format!(
            "{SSE}Trailer: X-Checksum\r\n\r\n3;id=5\r\ndat\r\nA\r\na: hi\n\nend\r\n0\r\nX-Checksum: unrelated\r\n\r\n"
        );
        all_splits(wire.as_bytes(), b"data: hi\n\nend");
        all_splits(format!("{SSE}\r\n0\r\n\r\n").as_bytes(), b"");
    }

    #[test]
    fn long_sse_retains_only_the_last_body_bytes() {
        let body = (0..=250u8)
            .cycle()
            .take(2 * MAX_REPLY + 73)
            .collect::<Vec<_>>();
        for width in [1, 4093, body.len()] {
            let mut r = Response::new();
            let head = format!("{SSE}\r\n{:x}\r\n", body.len());
            assert!(matches!(r.feed(head.as_bytes()), Outcome::Pending));
            for part in body.chunks(width) {
                assert!(matches!(r.feed(part), Outcome::Pending));
                assert!(r.tail.len() <= MAX_REPLY);
            }
            let result = r.feed(b"\r\n0\r\nX-Final: omitted\r\n\r\n");
            assert!(matches!(result, Outcome::Complete(b) if b == body[body.len() - MAX_REPLY..]));
        }
    }

    #[test]
    fn truncated_messages_never_commit() {
        for wire in [
            format!("{JSON}Content-Length: 3\r\n\r\n{{}}"),
            format!("{SSE}\r\n3\r\nab"),
            format!("{SSE}\r\n1\r\nx\r\n0\r\nX-End: ok\r\n"),
        ] {
            assert!(matches!(
                Response::new().feed(wire.as_bytes()),
                Outcome::Pending
            ));
        }
    }

    #[test]
    fn encoded_success_only_publishes_the_request() {
        for wire in [
            format!("{JSON}Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\nbody"),
            format!("{SSE}Content-Encoding: br, zstd\r\n\r\n4\r\nbody\r\n0\r\nX-End: ok\r\n\r\n"),
        ] {
            all_splits(wire.as_bytes(), b"");
            let extra = format!("{wire}extra");
            assert!(matches!(
                Response::new().feed(extra.as_bytes()),
                Outcome::CompleteWithSurplus(b) if b.is_empty()
            ));
        }
    }

    #[test]
    fn skipped_get_consumes_the_body_but_head_only_consumes_metadata() {
        for wire in [
            format!("{JSON}Content-Length: 4\r\n\r\nbody"),
            format!("{SSE}\r\n4\r\nbody\r\n0\r\nX-End: ok\r\n\r\n"),
        ] {
            discard_splits(&wire, || Response::skipping(false));
            let end = wire.find("\r\n\r\n").unwrap() + 4;
            discard_splits(&wire[..end], || Response::skipping(true));
        }
        discard_splits("HTTP/1.1 200 OK\r\n\r\n", || Response::skipping(true));
        for wire in [
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 400\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            discard_splits(wire, Response::new);
            discard_splits(wire, || Response::skipping(false));
        }
    }

    #[test]
    fn failed_sensitive_and_ineligible_responses_finish_without_history() {
        for prefix in [
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json",
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json",
            "HTTP/1.1 503 Unavailable\r\nContent-Type: application/json\r\nContent-Encoding: gzip",
            "HTTP/1.1 200 OK\r\nContent-Type: application/jsonx",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-16",
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream",
            "HTTP/1.1 200 OK",
        ] {
            discard_splits(
                &format!("{prefix}\r\nContent-Length: 4\r\n\r\nbody"),
                Response::new,
            );
            discard_splits(
                &format!("{prefix}\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"),
                Response::new,
            );
        }
        for field in [
            "Content-Type: application/json",
            "Set-Cookie: x=y",
            "X-API-Key: x",
            "Proxy-Authentication-Info: x",
            "X-Auth-Token: x",
        ] {
            discard_splits(
                &format!(
                    "{JSON}{field}\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nbody"
                ),
                Response::new,
            );
            discard_splits(
                &format!("{SSE}{field}\r\n\r\n4\r\nbody\r\n0\r\n\r\n"),
                Response::new,
            );
        }
        discard_splits(
            &format!("{SSE}Trailer: Set-Cookie\r\n\r\n4\r\nbody\r\n0\r\nSet-Cookie: x=y\r\n\r\n"),
            Response::new,
        );
    }

    #[test]
    fn undeclared_sensitive_trailer_discards_an_already_collected_tail() {
        let wire = format!("{SSE}\r\n4\r\nbody\r\n0\r\nSet-Cookie: x=y\r\n\r\n");
        for split in 0..wire.len() {
            let mut r = Response::new();
            assert!(matches!(
                r.feed(&wire.as_bytes()[..split]),
                Outcome::Pending
            ));
            assert!(matches!(
                r.feed(&wire.as_bytes()[split..]),
                Outcome::Discard { surplus: false }
            ));
            assert_eq!(r.tail.capacity(), 0);
        }
    }

    #[test]
    fn ambiguous_framing_is_rejected_even_when_skipping() {
        for field in [
            "Content-Length: 0",
            "Transfer-Encoding: chunked",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Trailer: X-End",
            "Content-Length : 0",
            "X-Test: x\nX-Next: y",
        ] {
            let wire = format!("{JSON}{field}\r\nContent-Length: 0\r\n\r\n");
            for mut r in [
                Response::new(),
                Response::skipping(false),
                Response::skipping(true),
            ] {
                assert!(matches!(r.feed(wire.as_bytes()), Outcome::Unsupported));
            }
        }
        for wire in [
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nContent-Length: 4\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 429 Busy\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 500 Error\r\nSet-Cookie: x=y\r\nContent-Length: -1\r\n\r\n",
        ] {
            assert!(matches!(
                Response::new().feed(wire.as_bytes()),
                Outcome::Unsupported
            ));
        }
    }

    #[test]
    fn malformed_framing_and_trailers() {
        for end in [
            "\r\n",
            "Content-Length: +1\r\n\r\nx",
            "Content-Length: 18446744073709551616\r\n\r\n",
            "Transfer-Encoding: gzip, chunked\r\n\r\n",
        ] {
            let wire = format!("{JSON}{end}");
            assert!(matches!(
                Response::new().feed(wire.as_bytes()),
                Outcome::Unsupported
            ));
        }
        for end in [
            "+1\r\n",
            "1;=bad\r\n",
            "10000000000000000\r\n",
            "1\r\nx!",
            "0\n\n",
            "0\r\nContent-Length: 0\r\n\r\n",
            "0\r\nbroken\r\n\r\n",
        ] {
            let wire = format!("{SSE}\r\n{end}");
            for mut r in [Response::new(), Response::skipping(false)] {
                assert!(matches!(r.feed(wire.as_bytes()), Outcome::Unsupported));
            }
        }
    }

    #[test]
    fn surplus_never_enters_the_first_response() {
        for first in [
            format!("{JSON}Content-Length: 2\r\n\r\n{{}}"),
            format!("{SSE}\r\n2\r\n{{}}\r\n0\r\n\r\n"),
        ] {
            let wire = format!("{first}HTTP/1.1 200 OK\r\nSet-Cookie: x=y\r\n\r\n");
            for split in 0..first.len() {
                let mut r = Response::new();
                assert!(matches!(
                    r.feed(&wire.as_bytes()[..split]),
                    Outcome::Pending
                ));
                let outcome = r.feed(&wire.as_bytes()[split..]);
                assert!(matches!(outcome, Outcome::CompleteWithSurplus(b) if b.as_ref() == b"{}"));
            }
            let mut r = Response::new();
            assert!(
                matches!(r.feed(first.as_bytes()), Outcome::Complete(b) if b.as_ref() == b"{}")
            );
            assert!(matches!(
                r.feed(&wire.as_bytes()[first.len()..]),
                Outcome::Unsupported
            ));
        }
    }

    #[test]
    fn metadata_limits_apply_across_reads_to_each_block() {
        for prefix in [
            format!("{JSON}X-Pad: "),
            format!("{SSE}\r\n1;x="),
            format!("{SSE}\r\n0\r\nX-Pad: "),
        ] {
            for mut r in [Response::new(), Response::skipping(false)] {
                assert!(matches!(r.feed(prefix.as_bytes()), Outcome::Pending));
                assert!(matches!(
                    r.feed(&vec![b'x'; MAX_HEAD]),
                    Outcome::Unsupported
                ));
            }
        }
    }
}
