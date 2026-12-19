use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

use super::{MAX_BODY, MAX_HEAD, RAW_CHUNK, Upload, UploadReader, mask, valid_http};

const UPGRADE: &[u8] = b"GET /v1/responses HTTP/1.1\r\nHost: example.org\r\n\
    Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const HELLO: &[u8] = &[
    0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
];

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
                scope: Some(_),
            }) = reader.next().await.unwrap()
            else {
                panic!("failed to recognize complete request at split {split}");
            };
            assert_eq!(head, wire[..wire.len() - body.len()]);
            assert_eq!(bytes, body.as_bytes());
            assert!(valid_http(&head, bytes.len()));
            assert!(!valid_http(&head, bytes.len() + 1));
            assert!(!valid_http(wire, bytes.len()));
        }
        assert!(reader.next().await.unwrap().is_none());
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

#[tokio::test]
async fn stalled_prefix_or_body_flushes_before_eof_and_late_bytes_survive() {
    let large = post(
        "/v1/messages",
        "example.org",
        "",
        &"a".repeat(RAW_CHUNK * 2),
    );
    for prefix in [b"PO".as_slice(), &large.as_bytes()[..RAW_CHUNK + 512]] {
        let (mut writer, socket) = duplex(prefix.len() + 32);
        writer.write_all(prefix).await.unwrap();
        let mut reader = UploadReader::new(socket);
        let Some(Upload::Raw(first)) = timeout(Duration::from_secs(2), reader.next())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("stalled TCP bytes were not released");
        };
        writer.write_all(b"late").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut wire = first.to_vec();
        wire.extend(raw_bytes(&mut reader).await);
        assert_eq!(wire, [prefix, b"late"].concat());
    }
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
                Upload::Http { .. } => panic!("WS was treated as HTTP"),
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
        let mut head = vec![0x81];
        if n < 126 {
            head.push(0x80 | u8::try_from(n).unwrap());
        } else if let Ok(short) = u16::try_from(n) {
            head.push(0xfe);
            head.extend(short.to_be_bytes());
        } else {
            head.push(0xff);
            head.extend((n as u64).to_be_bytes());
        }
        let key = [1, 2, 3, 4];
        head.extend(key);
        let mut body = vec![b'!'; n];
        mask(&head, &mut body).unwrap();
        assert!(
            body.iter()
                .enumerate()
                .all(|(i, &b)| b == b'!' ^ key[i % 4])
        );
    }
}

#[tokio::test]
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
