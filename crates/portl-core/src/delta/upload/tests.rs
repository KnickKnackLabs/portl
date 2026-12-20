use std::pin::pin;
use std::time::Duration;

use futures_util::poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, Chain, duplex};
use tokio::time::{Instant, advance, timeout};

use super::{
    MAX_BODY, MAX_HEAD, MAX_MASKED, MIN_MASKED, Negotiated, RAW_CHUNK, UpgradeObserver, Upload,
    UploadReader, Version, mask, mask_pmd, streamed_post_len, upgrade_request, valid_http,
    valid_plain_http,
};

const UPGRADE: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.org\r\n\
    Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const HELLO: &[u8] = &[
    0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
];
const SWITCHING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

fn post(path: &str, host: &str, extra: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json; charset=UTF-8\r\n\
         Content-Length: {}\r\n{extra}\r\n{body}",
        body.len()
    )
}

async fn raw_bytes<R: AsyncRead + Unpin>(reader: &mut UploadReader<R>) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(part) = reader.next().await.unwrap() {
        let Upload::Raw(bytes) = part else {
            panic!("expected passthrough")
        };
        assert!((1..=RAW_CHUNK).contains(&bytes.len()));
        out.extend_from_slice(&bytes);
    }
    out
}

#[tokio::test]
async fn json_sse_request_survives_every_split_and_keep_alive() {
    let extra =
        "Authorization: Bearer token\r\nx-session-id: test\r\nAccept: text/event-stream\r\n";
    let body = r#"{"stream":true,"input":"mưa"}"#;
    let request = post("/v1/responses", "example.org", extra, body);
    let wire = request.as_bytes();
    for split in 1..wire.len() {
        let (a, b) = wire.split_at(split);
        let mut reader = UploadReader::new(a.chain(b).chain(wire));
        for _ in 0..2 {
            let Some(Upload::Http {
                head,
                body: bytes,
                scope: Some(scope),
            }) = reader.next().await.unwrap()
            else {
                panic!("failed to recognize complete request at split {split}");
            };
            assert_eq!(head, wire[..wire.len() - body.len()]);
            assert_eq!(bytes, body.as_bytes());
            assert_eq!(valid_http(&head, bytes.len(), true).unwrap(), Some(scope));
            assert!(valid_http(&head, bytes.len(), false).unwrap().is_none());
            assert_eq!(streamed_post_len(&head), Some(bytes.len() as u64));
            assert!(valid_plain_http(&head, bytes.len()));
            assert!(!valid_plain_http(&head, 0));
            assert!(valid_http(&head, bytes.len() + 1, true).is_err());
            assert!(valid_http(wire, bytes.len(), true).is_err());
            assert_eq!(streamed_post_len(wire), None);
        }
        assert!(reader.next().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn bodiless_request_then_post_keeps_exact_boundaries_at_every_split() {
    let next = post("/v1/responses", "example.org", "", &"a".repeat(512));
    for (request, extra) in [
        ("GET /", ""),
        ("GET /v1/models", "Content-Length: 0\r\n"),
        ("HEAD /ready", ""),
        ("OPTIONS *", ""),
        ("DELETE /v1/session", ""),
        ("POST /", "Content-Length: 0\r\n"),
    ] {
        let first = format!("{request} HTTP/1.1\r\nHost: example.org\r\n{extra}\r\n");
        let first = first.as_bytes();
        for split in 0..=first.len() {
            let (a, b) = first.split_at(split);
            let mut reader = UploadReader::new(a.chain(b).chain(next.as_bytes()));
            let Some(Upload::PlainHttp { head }) = reader.next().await.unwrap() else {
                panic!("unrecognized bodiless request at split {split}");
            };
            assert_eq!(head, first);
            assert!(valid_plain_http(&head, 0));
            assert!(!valid_plain_http(&head, 1));
            assert!(valid_http(&head, 0, false).is_err());
            assert_eq!(streamed_post_len(&head), None);
            let Some(Upload::Http { head, body, .. }) = reader.next().await.unwrap() else {
                panic!("compression disabled after bodiless request at split {split}");
            };
            assert_eq!([&head[..], &body[..]].concat(), next.as_bytes());
            assert!(reader.next().await.unwrap().is_none());
        }
    }
}

#[tokio::test]
async fn ambiguous_get_or_zero_length_post_never_resynchronizes() {
    let next = post("/v1/responses", "example.org", "", "{}");
    for extra in [
        "Content-Length: 1\r\n",
        "Content-Length: 00\r\n",
        "Content_Length: 0\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Transfer_Encoding: chunked\r\n",
        "Expect: 100-continue\r\n",
        "Upgrade: websocket\r\n",
        "Connection: upgrade\r\n",
        "Content-Encoding: gzip\r\n",
    ] {
        let first = format!("GET / HTTP/1.1\r\nHost: example.org\r\n{extra}\r\n");
        assert!(!valid_plain_http(first.as_bytes(), 0));
        let mut reader = UploadReader::new(first.as_bytes().chain(next.as_bytes()));
        assert_eq!(
            raw_bytes(&mut reader).await,
            [first.as_bytes(), next.as_bytes()].concat()
        );
    }
    for method in ["GET", "POST"] {
        let wire =
            format!("{method} / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n{next}");
        assert_eq!(
            raw_bytes(&mut UploadReader::new(wire.as_bytes())).await,
            wire.as_bytes()
        );
    }
}

#[tokio::test]
async fn ambiguous_or_ineligible_http_stays_byte_exact() {
    let request = post("/v1/messages", "example.org", "", "{}");
    for wire in [
        request.replace("POST", "PUT"),
        request.replace("HTTP/1.1", "HTTP/1.0"),
        request.replace("application/json", "application/octet-stream"),
        request.replace("\r\nHost:", "\nHost:"),
        request.replace("Length: 2", "Length: 2, 2"),
        request.replace("Length: 2", "Length: +2"),
        request.replace("Length: 2", "Length : 2"),
        request.replace("Length: 2", &format!("Length: {}", MAX_BODY + 1)),
        request.replace("Length: 2", "Length: 99999999999999999999999"),
        request.replace("Length: 2", "Length: 3"),
        request.replace("example.org", &"a".repeat(MAX_HEAD)),
        request.repeat(2),
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_owned(),
        "POST /partial HTTP/1.1\r".to_owned(),
    ] {
        assert_eq!(
            raw_bytes(&mut UploadReader::new(wire.as_bytes())).await,
            wire.as_bytes()
        );
    }
    for extra in [
        "content-length: 2",
        "CONTENT-LENGTH: 1",
        "Host: other.example",
        "Transfer-Encoding: chunked",
        "Transfer_Encoding: chunked",
        "Connection: content-length",
        "Expect: 100-continue",
        "Content-Encoding: gzip",
        "Content-Type: application/json",
        " x-folded: value",
    ] {
        let wire = post("/v1/messages", "example.org", &format!("{extra}\r\n"), "{}");
        assert_eq!(
            raw_bytes(&mut UploadReader::new(wire.as_bytes())).await,
            wire.as_bytes()
        );
    }
    let tls = b"\x16\x03\x01\x00\x02\xff\x00";
    assert_eq!(raw_bytes(&mut UploadReader::new(&tls[..])).await, tls);
}

#[test]
fn streamed_posts_require_one_complete_unambiguous_length() {
    let head = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\n\r\n";
    for length in [
        "",
        "0",
        "02",
        "+2",
        "-1",
        "2, 2",
        "2 0",
        "18446744073709551616",
    ] {
        assert_eq!(
            streamed_post_len(head.replace('2', length).as_bytes()),
            None
        );
    }
    for field in [
        "content-length: 2",
        "Content_Length: 2",
        "Transfer-Encoding: chunked",
        "Transfer_Encoding: chunked",
        "TE: trailers",
        "Trailer: checksum",
        "Expect: 100-continue",
        "Connection: content-length",
        "Upgrade: websocket",
        "Content-Encoding: gzip,",
        "Content-Encoding: gzip; invalid",
        "Host: other.example",
        " folded: value",
    ] {
        assert_eq!(streamed_post_len(&with_field(head.as_bytes(), field)), None);
    }
    for invalid in [
        head.replace("POST", "GET"),
        head.replace("HTTP/1.1", "HTTP/1.0"),
        head.replace("\r\nHost", "\nHost"),
        head.replace("example.org", &"a".repeat(MAX_HEAD)),
        head.repeat(2),
        format!("{head}x"),
    ] {
        assert_eq!(streamed_post_len(invalid.as_bytes()), None);
    }
}

#[tokio::test]
async fn opaque_v3_posts_resume_only_at_the_exact_boundary_at_every_split() {
    let body = post("/inside", "example.org", "", "{}");
    let next = post("/after", "example.org", "", "[]");
    for fields in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: br, gzip\r\n",
    ] {
        let head = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n{fields}\r\n",
            body.len()
        );
        let head = head.as_bytes();
        assert_eq!(streamed_post_len(head), Some(body.len() as u64));
        assert!(!valid_plain_http(head, body.len()));
        let first = [head, body.as_bytes()].concat();
        for split in 0..=first.len() {
            let (a, b) = first.split_at(split);
            let mut reader =
                UploadReader::new(a.chain(b).chain(next.as_bytes())).with_version(Version::V3);
            let Some(Upload::Raw(raw)) = reader.next().await.unwrap() else {
                panic!("expected a separate raw POST head");
            };
            assert_eq!(raw, head);
            expect_raw(&mut reader, body.as_bytes()).await;
            let Some(Upload::Http { head, body, .. }) = reader.next().await.unwrap() else {
                panic!("lost the request following an opaque body at split {split}");
            };
            assert_eq!([&head[..], &body[..]].concat(), next.as_bytes());
            assert!(reader.next().await.unwrap().is_none());
        }
        let wire = [first.as_slice(), next.as_bytes()].concat();
        let mut legacy = UploadReader::new(first.as_slice().chain(next.as_bytes()));
        assert_eq!(raw_bytes(&mut legacy).await, wire);
        // The next request was already prefetched: no resynchronization.
        let mut pipelined = UploadReader::new(wire.as_slice()).with_version(Version::V3);
        assert_eq!(raw_bytes(&mut pipelined).await, wire);
    }
}

#[tokio::test]
async fn oversized_posts_release_the_head_immediately_and_clip_at_eof() {
    for len in [MAX_BODY as u64 + 1, u64::MAX] {
        let head = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Type: application/json\r\n\
             Content-Length: {len}\r\n\r\n"
        );
        assert_eq!(streamed_post_len(head.as_bytes()), Some(len));
        assert!(valid_http(head.as_bytes(), MAX_BODY + 1, false).is_err());
        let (mut writer, socket) = duplex(512);
        writer.write_all(head.as_bytes()).await.unwrap();
        let mut reader = UploadReader::new(socket).with_version(Version::V3);
        let Some(Upload::Raw(raw)) = timeout(Duration::from_millis(100), reader.next())
            .await
            .expect("waited for an opaque body")
            .unwrap()
        else {
            panic!("oversized POST was not streamed");
        };
        assert_eq!(raw, head.as_bytes());
        assert!(reader.body.capacity() <= RAW_CHUNK);
        writer.write_all(UPGRADE).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(raw_bytes(&mut reader).await, UPGRADE);
    }
}

#[tokio::test(start_paused = true)]
async fn trickling_prefix_falls_back_at_the_absolute_deadline() {
    let request = post("/v1/messages", "example.org", "", "{}");
    let bytes = request.as_bytes();
    let (mut writer, socket) = duplex(bytes.len() * 2);
    writer.write_all(&bytes[..2]).await.unwrap();
    let mut reader = UploadReader::new(socket);
    let started = Instant::now();
    let first = {
        let mut next = pin!(reader.next());
        assert!(poll!(&mut next).is_pending());
        advance(Duration::from_millis(60)).await;
        writer.write_all(&bytes[2..3]).await.unwrap();
        assert!(poll!(&mut next).is_pending());
        // 110 ms from the start, well before an idle timeout could fire.
        timeout(Duration::from_millis(50), next)
            .await
            .expect("trickled bytes extended the prefix deadline")
            .unwrap()
    };
    assert!(started.elapsed() >= Duration::from_millis(100));
    let Some(Upload::Raw(first)) = first else {
        panic!("expected raw prefix while the socket was open");
    };
    assert_eq!(first, &bytes[..3]);

    writer.write_all(&bytes[3..]).await.unwrap();
    writer.write_all(bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let mut wire = first.to_vec();
    wire.extend(raw_bytes(&mut reader).await);
    // An incomplete HTTP prefix has no trusted boundary to resume from.
    assert_eq!(wire, [bytes, bytes].concat());
}

#[tokio::test(start_paused = true)]
async fn trickling_body_releases_capacity_and_stops_exactly_at_next_post() {
    let first = post("/v1/messages", "example.org", "", &"b".repeat(MAX_BODY));
    let next = post("/v1/messages", "example.org", "", "{}");
    let split = RAW_CHUNK + 512;
    let (mut writer, socket) = duplex(first.len() + next.len());
    writer.write_all(&first.as_bytes()[..split]).await.unwrap();
    let mut reader = UploadReader::new(socket);
    let started = Instant::now();
    let head = {
        let mut next = pin!(reader.next());
        assert!(poll!(&mut next).is_pending());
        advance(Duration::from_millis(150)).await;
        writer
            .write_all(&first.as_bytes()[split..=split])
            .await
            .unwrap();
        assert!(poll!(&mut next).is_pending());
        // 260 ms from the start, well before an idle timeout could fire.
        timeout(Duration::from_millis(110), next)
            .await
            .expect("trickled bytes extended the body deadline")
            .unwrap()
    };
    assert!(started.elapsed() >= Duration::from_millis(250));
    let Some(Upload::Raw(head)) = head else {
        panic!("expected raw request head while the socket was open");
    };
    let mut received = head.to_vec();
    while received.len() < split + 1 {
        let Some(Upload::Raw(bytes)) = timeout(Duration::from_secs(2), reader.next())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected unmodified partial request");
        };
        assert!(bytes.len() <= RAW_CHUNK);
        received.extend_from_slice(&bytes);
    }
    assert_eq!(received, &first.as_bytes()[..=split]);
    assert!(reader.pending.capacity() <= RAW_CHUNK);
    assert!(reader.body.capacity() <= RAW_CHUNK);
    writer
        .write_all(&first.as_bytes()[split + 1..])
        .await
        .unwrap();
    writer.write_all(next.as_bytes()).await.unwrap();
    writer.shutdown().await.unwrap();
    while received.len() < first.len() {
        let Some(Upload::Raw(bytes)) = reader.next().await.unwrap() else {
            panic!("timed-out body was reinterpreted");
        };
        assert!(bytes.len() <= RAW_CHUNK);
        received.extend_from_slice(&bytes);
    }
    assert_eq!(received, first.as_bytes());
    let Some(Upload::Http { head, body, .. }) = reader.next().await.unwrap() else {
        panic!("lost the next request");
    };
    assert_eq!([&head[..], &body[..]].concat(), next.as_bytes());
    assert!(reader.next().await.unwrap().is_none());
}

async fn scope(path: &str, host: &str, extra: &str, body: &str) -> Option<[u8; 32]> {
    let wire = post(path, host, extra, body);
    let mut reader = UploadReader::new(wire.as_bytes());
    let Some(Upload::Http { scope, .. }) = reader.next().await.unwrap() else {
        panic!("expected independent or scoped JSON upload");
    };
    scope
}

#[tokio::test]
async fn only_explicit_inference_sessions_share_history() {
    let path = "/v1/responses";
    let host = "example.org:8317";
    let auth = "Authorization: Bearer a\r\nx-session-id: bc\r\n";
    let original = scope(path, host, auth, "{}").await.unwrap();
    let traced = format!("{auth}X-Request-ID: 1\r\n");
    assert!(scope(path, host, &traced, "[1,2]").await == Some(original));
    for (route, authority, extra) in [
        ("/v1/messages", host, auth),
        ("/v1/responses?tenant=b", host, auth),
        (path, "example.org:8318", auth),
        (
            path,
            host,
            "Authorization: Bearer ab\r\nx-session-id: c\r\n",
        ),
        (
            path,
            host,
            "Authorization: Bearer b\r\nx-session-id: bc\r\n",
        ),
        (
            path,
            host,
            "Authorization: Bearer a\r\nx-session-id: bd\r\n",
        ),
        (
            path,
            host,
            "Authorization: Bearer a\r\nx-session-id: bc\r\nX-Tenant: b\r\n",
        ),
        (path, host, "x-api-key: a\r\nsession_id: bc\r\n"),
        (path, host, "api-key: a\r\nsession_id: bc\r\n"),
        (path, host, "x-goog-api-key: a\r\nsession_id: bc\r\n"),
    ] {
        assert!(scope(route, authority, extra, "{}").await.unwrap() != original);
    }
    assert!(scope("/auth/login", host, auth, "{}").await.is_none());
    for extra in [
        "",
        "x-session-id: s\r\n",
        "Authorization: Bearer a\r\n",
        "Authorization: Bearer a\r\nX-Request-ID: r\r\n",
        "Authorization: Bearer a\r\nsession_id: \r\n",
        "Authorization: Bearer \r\nsession_id: s\r\n",
        "Authorization: Bearer a\r\nx-api-key: b\r\nsession_id: s\r\n",
        "api-key: a\r\nx-session-id: a\r\nsession_id: b\r\n",
    ] {
        assert!(scope(path, host, extra, "{}").await.is_none());
    }
}

#[tokio::test]
async fn scope_ignores_per_turn_metadata_but_keeps_each_identity() {
    let path = "/backend-api/codex/responses";
    let host = "example.org";
    let first = "Authorization: Bearer a\r\nsession_id: s\r\nconversation_id: c\r\n\
        Cookie: user=1\r\nX-Tenant: org\r\nIdempotency-Key: k1\r\nX-Idempotency-Key: i1\r\n\
        X-Codex-Turn-State: t1\r\nX-Codex-Turn-Metadata: m1\r\nX-Stainless-Retry-Count: 0\r\n\
        Traceparent: first\r\nConnection: keep-alive\r\nDate: yesterday\r\n";
    let second = "X-STAINLESS-RETRY-COUNT: 1\r\nCONVERSATION_ID: c\r\ncookie: user=1\r\n\
        X-Idempotency-Key: i2\r\nX-Codex-Turn-State: t2\r\nx-codex-turn-metadata: m2\r\n\
        SESSION_ID: s\r\nx-tenant: org\r\nauthorization: Bearer a\r\nidempotency-key: k2\r\n\
        X-Request-Id: second\r\nDate: today\r\n";
    let original = scope(path, host, first, "{}").await.unwrap();
    assert_eq!(scope(path, host, second, "[1,2]").await, Some(original));
    for changed in [
        first.replace("conversation_id: c", "conversation_id: d"),
        first.replace("session_id: s", "session_id: t"),
        first.replace("user=1", "user=2"),
        first.replace("org", "org2"),
        first.replace("Bearer a", "Bearer b"),
    ] {
        assert_ne!(scope(path, host, &changed, "{}").await.unwrap(), original);
    }
    let no_session = first.replace("session_id: s\r\n", "");
    assert!(scope(path, host, &no_session, "{}").await.is_none());
}

#[tokio::test]
async fn ws_controls_fragments_and_binary_stay_raw_between_text_frames() {
    let other = [
        0x01, 0x81, 0, 0, 0, 0, b'a', // non-final text
        0x89, 0x80, 1, 2, 3, 4, // interleaved ping
        0x80, 0x81, 1, 2, 3, 4, b'b', // final continuation
        0x82, 0x81, 1, 2, 3, 4, 0xff, // binary
        0x81, 0x01, b'x', // unmasked
    ];
    let wire = [UPGRADE, HELLO, &other, HELLO].concat();
    for split in 1..wire.len() {
        let (a, b) = wire.split_at(split);
        let mut reader = UploadReader::new(a.chain(b));
        let mut reconstructed = Vec::new();
        let mut text = 0;
        while let Some(part) = reader.next().await.unwrap() {
            match part {
                Upload::Raw(bytes) => reconstructed.extend_from_slice(&bytes),
                Upload::Ws { head, body } => {
                    assert_eq!(head, HELLO[..6]);
                    assert_eq!(body, "Hello");
                    let mut masked = body.to_vec();
                    mask(&head, &mut masked).unwrap();
                    reconstructed.extend_from_slice(&head);
                    reconstructed.extend(masked);
                    text += 1;
                }
                Upload::Masked { .. } => panic!("v2 emitted a PMD frame"),
                Upload::Http { .. } | Upload::PlainHttp { .. } => panic!("WS was treated as HTTP"),
            }
        }
        assert_eq!(text, 2);
        assert_eq!(reconstructed, wire);
    }
}

#[tokio::test]
async fn extension_offers_bad_frames_and_incomplete_frames_are_opaque() {
    let extension = b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
    for wire in [
        [&UPGRADE[..UPGRADE.len() - 2], extension, HELLO].concat(),
        [UPGRADE, &[0xc1, 0x80, 0, 0, 0, 0], HELLO].concat(),
        [UPGRADE, &[0x81, 0xfe, 0, 1, 0, 0, 0, 0, 0], HELLO].concat(),
        [
            UPGRADE,
            &[0x81, 0xff, 0, 0, 0, 0, 0, 0x20, 0, 1, 0, 0, 0, 0],
            HELLO,
        ]
        .concat(),
        [UPGRADE, &HELLO[..3]].concat(),
        [UPGRADE, &HELLO[..9]].concat(),
    ] {
        assert_eq!(
            raw_bytes(&mut UploadReader::new(wire.as_slice())).await,
            wire
        );
    }
}

fn with_field(head: &[u8], field: &str) -> Vec<u8> {
    [&head[..head.len() - 2], field.as_bytes(), b"\r\n\r\n"].concat()
}

fn with_extension(head: &[u8], value: &str) -> Vec<u8> {
    with_field(head, &format!("Sec-WebSocket-Extensions: {value}"))
}

fn offer() -> Vec<u8> {
    with_extension(UPGRADE, "permessage-deflate")
}

#[tokio::test]
async fn cleanly_declined_extension_allows_text_after_every_response_split() {
    let offer = offer();
    assert!(!valid_plain_http(&offer, 0));
    for split in 0..=SWITCHING.len() {
        let observer = UpgradeObserver::default();
        let mut reader =
            UploadReader::new(offer.as_slice().chain(HELLO)).with_upgrade(observer.clone());
        assert_eq!(observer.observe(SWITCHING), None);
        let Some(Upload::Raw(head)) = reader.next().await.unwrap() else {
            panic!("upgrade was not forwarded raw");
        };
        assert_eq!(head, offer);
        let (a, b) = SWITCHING.split_at(split);
        let _ = observer.observe(a);
        let _ = observer.observe(&[b, b"\x81\x00"].concat());
        let Some(Upload::Ws { head, body }) = reader.next().await.unwrap() else {
            panic!("declined extension not recognized at split {split}");
        };
        assert_eq!(head, HELLO[..6]);
        assert_eq!(body, "Hello");
    }
}

#[tokio::test]
async fn unknown_rejected_or_accepted_extension_stays_raw() {
    let offer = offer();
    let switching = str::from_utf8(SWITCHING).unwrap();
    for reply in [
        String::new(),
        "HTTP/1.1 403 Forbidden\r\n\r\n".to_owned(),
        "HTTP/1.1 101 Switching Protocols\r\n".to_owned(),
        switching.replace("Upgrade: websocket", "Upgrade: h2c"),
        switching.replace("Connection: Upgrade", "Connection: close"),
        switching.replace("Sec-WebSocket-Accept:", "Other:"),
        switching.replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "AA=="),
        switching.replace("\r\nUpgrade:", "\nUpgrade:"),
        switching.replace("101", "200"),
        switching.replace(
            "\r\n\r\n",
            "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        ),
        switching.replace("\r\n\r\n", "\r\nSec_WebSocket_Extensions: other\r\n\r\n"),
        switching.replace("\r\n\r\n", "\r\nConnection: Upgrade\r\n\r\n"),
        switching.replace(
            "\r\n\r\n",
            &format!("\r\nX: {}\r\n\r\n", "x".repeat(MAX_HEAD)),
        ),
    ] {
        let observer = UpgradeObserver::default();
        let mut reader = UploadReader::new(offer.as_slice().chain(HELLO).chain(HELLO))
            .with_upgrade(observer.clone());
        assert!(matches!(reader.next().await.unwrap(), Some(Upload::Raw(_))));
        let _ = observer.observe(reply.as_bytes());
        let Some(Upload::Raw(bytes)) = reader.next().await.unwrap() else {
            panic!("unconfirmed upgrade was transformed");
        };
        assert_eq!(bytes, HELLO);
        assert_eq!(observer.observe(SWITCHING), None);
        assert_eq!(raw_bytes(&mut reader).await, HELLO);
    }
}

const NO_CONTEXT: &str = "permessage-deflate; client_no_context_takeover";
const MASK_KEY: [u8; 4] = [1, 2, 3, 4];

fn masked_head(first: u8, n: usize) -> Vec<u8> {
    let mut head = vec![first];
    if n < 126 {
        head.push(0x80 | u8::try_from(n).unwrap());
    } else if let Ok(short) = u16::try_from(n) {
        head.push(0xfe);
        head.extend(short.to_be_bytes());
    } else {
        head.push(0xff);
        head.extend((n as u64).to_be_bytes());
    }
    head.extend(MASK_KEY);
    head
}

fn frame(first: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = masked_head(first, body.len());
    frame.extend(body.iter().enumerate().map(|(i, b)| b ^ MASK_KEY[i % 4]));
    frame
}

// Non-final DEFLATE stored blocks followed by the sync flush marker with
// its final four bytes stripped, as required by permessage-deflate.
fn stored_text(mut len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 5 * len.div_ceil(usize::from(u16::MAX)) + 1);
    while len != 0 {
        let n = u16::try_from(len).unwrap_or(u16::MAX);
        bytes.push(0);
        bytes.extend(n.to_le_bytes());
        bytes.extend((!n).to_le_bytes());
        bytes.resize(bytes.len() + usize::from(n), b'a');
        len -= usize::from(n);
    }
    bytes.push(0);
    bytes
}

async fn upgraded<'a, R: AsyncRead + Unpin>(
    request: &'a [u8],
    reply: &[u8],
    stream: R,
) -> UploadReader<Chain<&'a [u8], R>> {
    let observer = UpgradeObserver::default();
    let mut reader = UploadReader::new(request.chain(stream))
        .with_version(Version::V3)
        .with_upgrade(observer.clone());
    let Some(Upload::Raw(head)) = reader.next().await.unwrap() else {
        panic!("expected an untouched upgrade request");
    };
    assert_eq!(head, request);
    let _ = observer.observe(reply);
    reader
}

async fn expect_raw<R: AsyncRead + Unpin>(reader: &mut UploadReader<R>, mut wire: &[u8]) {
    while !wire.is_empty() {
        let Some(Upload::Raw(bytes)) = reader.next().await.unwrap() else {
            panic!("expected an untouched frame or frame fragment");
        };
        assert!(!bytes.is_empty() && wire.starts_with(&bytes));
        wire = &wire[bytes.len()..];
    }
}

async fn expect_hello<R: AsyncRead + Unpin>(reader: &mut UploadReader<R>) {
    let Some(Upload::Ws { head, body }) = reader.next().await.unwrap() else {
        panic!("expected an ordinary uncompressed text frame");
    };
    assert_eq!(head, HELLO[..6]);
    assert_eq!(body, "Hello");
}

async fn expect_masked<R: AsyncRead + Unpin>(reader: &mut UploadReader<R>, payload: &[u8]) {
    let Some(Upload::Masked { head, body }) = reader.next().await.unwrap() else {
        panic!("expected an unmasked but still deflated payload");
    };
    assert_eq!(head, masked_head(0xc1, payload.len()));
    assert_eq!(body, payload);
}

#[tokio::test]
async fn repeated_proxy_metadata_is_accepted_only_on_v3() {
    let request = offer();
    let reply = with_field(
        SWITCHING,
        "Via: 1.1 first\r\nvIa: 1.1 second\r\nVary: Origin\r\nVary: Accept",
    );
    let mut reader = upgraded(&request, &reply, HELLO).await;
    expect_hello(&mut reader).await;

    let observer = UpgradeObserver::default();
    let mut legacy =
        UploadReader::new(request.as_slice().chain(HELLO)).with_upgrade(observer.clone());
    expect_raw(&mut legacy, &request).await;
    assert_eq!(
        observer.observe(&reply),
        Some((reply.len(), Negotiated::Unsupported))
    );
    assert_eq!(raw_bytes(&mut legacy).await, HELLO);
}

#[test]
fn selected_pmd_and_subprotocol_match_one_offer_at_every_head_split() {
    let request = with_field(
        &with_extension(
            UPGRADE,
            "other, permessage-deflate; server_max_window_bits=10, \
             permessage-deflate; server_max_window_bits=14; client_max_window_bits",
        ),
        "Sec-WebSocket-Protocol: chat, realtime",
    );
    let reply = with_field(
        &with_extension(
            SWITCHING,
            "permessage-deflate; client_max_window_bits=\"15\"; server_max_window_bits=12; \
             server_no_context_takeover; client_no_context_takeover",
        ),
        "Sec-WebSocket-Protocol: \t realtime \t",
    );
    for split in 0..reply.len() {
        let observer = UpgradeObserver::default();
        observer.arm(upgrade_request(&request).unwrap());
        assert_eq!(observer.observe(&reply[..split]), None);
        assert!(!observer.allows_masked());
        assert_eq!(
            observer.observe(&[&reply[split..], b"\xc1\x02ab"].concat()),
            Some((
                reply.len() - split,
                Negotiated::Pmd {
                    client_no_context_takeover: true
                }
            ))
        );
        assert!(observer.allows_masked());
        assert_eq!(observer.observe(SWITCHING), None);
        assert!(observer.allows_masked());
    }
    let request = with_extension(UPGRADE, "unrecognized");
    assert_eq!(
        upgrade_request(&request).unwrap().observe(SWITCHING),
        Some((SWITCHING.len(), Negotiated::Plain))
    );
}

#[test]
fn malformed_offers_and_requests_with_surplus_data_never_arm() {
    for request in [
        [UPGRADE, HELLO].concat(),
        with_field(UPGRADE, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="),
        with_field(UPGRADE, "Sec-WebSocket-Protocol: chat, chat"),
        with_field(UPGRADE, "Content-Length: 1"),
        with_field(UPGRADE, "Transfer-Encoding: chunked"),
        with_extension(UPGRADE, "permessage-deflate; server_max_window_bits"),
        with_extension(UPGRADE, "permessage-deflate; client_max_window_bits=08"),
        with_extension(UPGRADE, "permessage-deflate; unknown=12"),
        with_extension(UPGRADE, "permessage-deflate,"),
        with_extension(UPGRADE, "permessage-deflate;client_no_context_takeover=1"),
    ] {
        assert!(upgrade_request(&request).is_none());
    }
}

#[tokio::test]
async fn wrong_accept_unknown_extensions_and_sensitive_or_ambiguous_switches_stay_raw() {
    let offer = offer();
    let wrong = str::from_utf8(SWITCHING).unwrap().replace("s3pP", "A3pP");
    for reply in [
        wrong.into_bytes(),
        with_field(SWITCHING, "Sec-WebSocket-Protocol: unoffered"),
        with_field(
            SWITCHING,
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        ),
        with_field(SWITCHING, "cOnNeCtIoN: Upgrade"),
        with_field(SWITCHING, "UPGRADE: websocket"),
        with_field(
            SWITCHING,
            "Sec-WebSocket-Other: a\r\nsec-websocket-other: b",
        ),
        with_extension(&with_extension(SWITCHING, NO_CONTEXT), NO_CONTEXT),
        with_field(SWITCHING, "Sec_WebSocket_Protocol: chat"),
        with_field(SWITCHING, "Content-Length: 0"),
        with_field(SWITCHING, "Set-Cookie: name=value"),
        with_field(SWITCHING, "X-Session-Id: test"),
        with_field(SWITCHING, "Transfer-Encoding: chunked"),
        with_extension(SWITCHING, "unknown"),
        with_extension(SWITCHING, "permessage-deflate, other"),
        with_extension(SWITCHING, "permessage-deflate; client_max_window_bits=15"),
        with_extension(SWITCHING, "permessage-deflate; server_max_window_bits=16"),
        with_extension(
            SWITCHING,
            "permessage-deflate; client_no_context_takeover=1",
        ),
        with_extension(SWITCHING, "permessage-deflate; unknown"),
        with_extension(
            SWITCHING,
            &format!("{NO_CONTEXT}; client_no_context_takeover"),
        ),
    ] {
        let mut reader = upgraded(&offer, &reply, HELLO.chain(HELLO)).await;
        assert_eq!(raw_bytes(&mut reader).await, [HELLO, HELLO].concat());
    }
    let reply = with_extension(SWITCHING, NO_CONTEXT);
    for request in [
        UPGRADE.to_vec(),
        with_extension(UPGRADE, "other"),
        with_extension(UPGRADE, "permessage-deflate; server_no_context_takeover"),
        with_extension(UPGRADE, "permessage-deflate; server_max_window_bits=12"),
    ] {
        let mut reader = upgraded(&request, &reply, HELLO).await;
        assert_eq!(raw_bytes(&mut reader).await, HELLO);
    }
}

#[tokio::test]
async fn v3_requires_confirmation_before_any_frame_even_without_an_offer() {
    let mut reader = upgraded(UPGRADE, SWITCHING, HELLO).await;
    expect_hello(&mut reader).await;
    let mut reader = upgraded(UPGRADE, &[], HELLO).await;
    assert_eq!(raw_bytes(&mut reader).await, HELLO);
    let early = [UPGRADE, HELLO].concat();
    let mut reader = UploadReader::new(early.as_slice())
        .with_version(Version::V3)
        .with_upgrade(UpgradeObserver::default());
    assert_eq!(raw_bytes(&mut reader).await, early);
}

#[tokio::test]
async fn mixed_deflate_frames_preserve_exact_boundaries_and_use_both_text_paths() {
    let request = offer();
    let reply = with_extension(SWITCHING, NO_CONTEXT);
    let payload = stored_text(MIN_MASKED - 6);
    let eligible = frame(0xc1, &payload);
    let other = [
        frame(0xc1, &stored_text(MIN_MASKED - 7)),
        frame(0xc2, &payload),
        frame(0x41, &payload[..12]),
        frame(0x89, b"ping"),
        frame(0x00, &payload[12..16]),
        frame(0x8a, b"pong"),
        frame(0x80, &payload[16..]),
        frame(0xc1, &stored_text(MAX_MASKED)),
    ]
    .concat();
    let wire = [HELLO, &eligible, &other, HELLO, &eligible].concat();
    for split in [1, HELLO.len() + 3, HELLO.len() + 9, wire.len() - 1] {
        let (a, b) = wire.split_at(split);
        let mut reader = upgraded(&request, &reply, a.chain(b)).await;
        expect_hello(&mut reader).await;
        expect_masked(&mut reader, &payload).await;
        expect_raw(&mut reader, &other).await;
        expect_hello(&mut reader).await;
        expect_masked(&mut reader, &payload).await;
        assert!(reader.next().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn only_a_confirmed_v3_no_context_reply_can_promote_compressed_frames() {
    let request = with_extension(UPGRADE, NO_CONTEXT);
    let reply = with_extension(SWITCHING, "permessage-deflate; server_no_context_takeover");
    let compressed = frame(0xc1, &stored_text(MIN_MASKED));
    let wire = [&compressed[..], HELLO].concat();
    let mut reader = upgraded(&request, &reply, wire.as_slice()).await;
    expect_raw(&mut reader, &compressed).await;
    expect_hello(&mut reader).await;

    let observer = UpgradeObserver::default();
    let mut reader =
        UploadReader::new(request.as_slice().chain(wire.as_slice())).with_upgrade(observer.clone());
    expect_raw(&mut reader, &request).await;
    let _ = observer.observe(&with_extension(SWITCHING, NO_CONTEXT));
    assert_eq!(raw_bytes(&mut reader).await, wire);
}

#[tokio::test]
async fn invalid_rsv_opcode_mask_or_fragment_chain_disables_later_frames() {
    let request = offer();
    let reply = with_extension(SWITCHING, NO_CONTEXT);
    for invalid in [
        frame(0xc9, b"ping"),
        frame(0xa1, b"reserved"),
        frame(0x83, b"reserved"),
        frame(0x80, b"orphan"),
        frame(0x09, b"fragment"),
        frame(0x89, &[0; 126]),
        [frame(0x41, b"data"), frame(0xc0, b"bad continuation")].concat(),
        [frame(0x01, b"data"), frame(0x81, b"new text")].concat(),
        vec![0x81, 0x01, b'x'],
    ] {
        let mut reader = upgraded(&request, &reply, invalid.as_slice().chain(HELLO)).await;
        assert_eq!(
            raw_bytes(&mut reader).await,
            [invalid.as_slice(), HELLO].concat()
        );
    }
    let invalid = frame(0xc1, &stored_text(128));
    let mut reader = upgraded(&request, SWITCHING, invalid.as_slice().chain(HELLO)).await;
    assert_eq!(
        raw_bytes(&mut reader).await,
        [invalid.as_slice(), HELLO].concat()
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_or_truncated_pmd_preserves_original_mask_and_resumes_at_next_boundary() {
    let request = offer();
    let reply = with_extension(SWITCHING, NO_CONTEXT);
    let payload = stored_text(MIN_MASKED);
    let wire = frame(0xc1, &payload);
    let (first, rest) = wire.split_at(9000);
    let mut truncated = upgraded(&request, &reply, first).await;
    assert_eq!(raw_bytes(&mut truncated).await, first);

    let (mut writer, socket) = duplex(2 * wire.len());
    writer.write_all(first).await.unwrap();
    let mut reader = upgraded(&request, &reply, socket).await;
    let started = Instant::now();
    timeout(Duration::from_millis(20), expect_raw(&mut reader, first))
        .await
        .expect("PMD waited for the ordinary text body deadline");
    assert!(started.elapsed() >= Duration::from_millis(8));
    writer.write_all(rest).await.unwrap();
    writer.write_all(&wire).await.unwrap();
    expect_raw(&mut reader, rest).await;
    expect_masked(&mut reader, &payload).await;
}

#[test]
fn pmd_mask_rejects_wrong_flags_nonminimal_lengths_and_out_of_range_without_mutation() {
    for size in [MIN_MASKED, 65_535, 65_536, MAX_MASKED] {
        let head = masked_head(0xc1, size);
        let mut body = vec![0x55; size];
        assert!(mask(&head, &mut body).is_err());
        mask_pmd(&head, &mut body).unwrap();
        assert!(
            body.iter()
                .enumerate()
                .all(|(i, &b)| b == 0x55 ^ MASK_KEY[i % 4])
        );
    }
    for size in [MIN_MASKED - 1, MAX_MASKED + 1] {
        let mut body = vec![0x55; size];
        assert!(mask_pmd(&masked_head(0xc1, size), &mut body).is_err());
        assert!(body.iter().all(|&b| b == 0x55));
    }
    let mut body = vec![0x55; MIN_MASKED];
    for head in [
        masked_head(0x81, MIN_MASKED),
        masked_head(0x41, MIN_MASKED),
        masked_head(0xc2, MIN_MASKED),
        masked_head(0xc1, MIN_MASKED + 1),
        vec![0xc1, 0x7e, 0x40, 0, 1, 2, 3, 4],
        vec![0xc1, 0xfe, 0x40, 0, 1, 2, 3],
        vec![0xc1, 0xfe, 0x40, 0, 1, 2, 3, 4, 5],
        vec![0xc1, 0xff, 0, 0, 0, 0, 0, 0, 0x40, 0, 1, 2, 3, 4],
    ] {
        assert!(mask_pmd(&head, &mut body).is_err());
        assert!(body.iter().all(|&b| b == 0x55));
    }
}

#[test]
fn mask_checks_arity_opcode_and_minimal_lengths_before_changing_bytes() {
    for head in [
        &HELLO[..5],
        &HELLO[..7],
        &[0x81, 5, 0, 0, 0, 0],
        &[0x01, 0x85, 0, 0, 0, 0],
        &[0x82, 0x85, 0, 0, 0, 0],
        &[0x81, 0x84, 0, 0, 0, 0],
        &[0x81, 0xfe, 0, 5, 0, 0, 0, 0],
        &[0x81, 0xff, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0],
    ] {
        let mut body = *b"Hello";
        assert!(mask(head, &mut body).is_err());
        assert_eq!(&body, b"Hello");
    }
    for n in [0_usize, 1, 125, 126, 65_535, 65_536] {
        let head = masked_head(0x81, n);
        let mut body = vec![b'!'; n];
        mask(&head, &mut body).unwrap();
        assert!(
            body.iter()
                .enumerate()
                .all(|(i, &b)| b == b'!' ^ MASK_KEY[i % 4])
        );
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_ws_body_forwards_the_original_masked_bytes() {
    let (mut writer, socket) = duplex(UPGRADE.len() + HELLO.len());
    writer.write_all(UPGRADE).await.unwrap();
    writer.write_all(&HELLO[..9]).await.unwrap();
    let mut reader = UploadReader::new(socket);
    let Some(Upload::Raw(upgrade)) = reader.next().await.unwrap() else {
        panic!("expected raw upgrade");
    };
    assert_eq!(upgrade, UPGRADE);
    let Some(Upload::Raw(head)) = timeout(Duration::from_secs(2), reader.next())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected raw frame prefix before closing the socket");
    };
    writer.write_all(&HELLO[9..]).await.unwrap();
    writer.shutdown().await.unwrap();
    let mut frame = head.to_vec();
    frame.extend(raw_bytes(&mut reader).await);
    assert_eq!(frame, HELLO);
}
