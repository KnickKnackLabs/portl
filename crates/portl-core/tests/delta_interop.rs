// Offline interop with a trusted local copy of OMP 19.8.2's delta-tunnel-frame.ts.
// PORTL_OMP_DELTA_SOURCE=/absolute/path/to/delta-tunnel-frame.ts cargo test -p portl-core --features test-util --test delta_interop -- --ignored

#![cfg(feature = "test-util")]

use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use portl_core::delta::codec::{Anchor, decode, encode};
use serde_json::json;

#[test]
#[ignore = "requires Bun >= 1.4.5 and PORTL_OMP_DELTA_SOURCE"]
fn cross_decode_omp_delta() -> Result<()> {
    let source = PathBuf::from(
        std::env::var_os("PORTL_OMP_DELTA_SOURCE")
            .context("set PORTL_OMP_DELTA_SOURCE to trusted OMP source")?,
    );
    ensure!(
        source.is_absolute() && source.is_file(),
        "expected an absolute path to a local OMP source file"
    );

    // Reuse distinct, nontrivial ranges so dropping either half of the
    // dictionary cannot silently turn these into independent round trips.
    let rest: Vec<_> = (0..4096_u32).flat_map(u32::to_le_bytes).collect();
    let base = Anchor {
        seq: 23,
        body: [b"prefix-old".as_slice(), &rest].concat().into(),
        reply: Bytes::new(),
    };
    let answered = Anchor {
        seq: 24,
        body: base.body.clone(),
        reply: (4096..8192_u32).flat_map(u32::to_le_bytes).collect(),
    };
    let cases = [
        (Vec::new(), None),
        (b"independent".to_vec(), None),
        (base.body.to_vec(), Some(&base)),
        (b"prefix".to_vec(), Some(&base)),
        ([b"prefix-new".as_slice(), &rest].concat(), Some(&base)),
        (
            [b"prefix-new".as_slice(), &rest, &answered.reply].concat(),
            Some(&answered),
        ),
        (
            [answered.body.as_ref(), &answered.reply].concat(),
            Some(&answered),
        ),
    ];
    let mut packets = Vec::new();
    let mut vectors = Vec::new();
    for (body, anchor) in &cases {
        let packet = encode(body, *anchor)?;
        vectors.push(json!({
            "body": STANDARD.encode(body),
            "anchor": anchor.map(|a| json!({
                "seq": a.seq,
                "body": STANDARD.encode(&a.body),
                "resp": STANDARD.encode(&a.reply),
            })),
            "base": packet.base,
            "keep": packet.keep,
            "len": packet.len,
            "sum": format!("{:016x}", packet.sum),
            "payload": STANDARD.encode(&packet.payload),
        }));
        packets.push(packet);
    }

    let mut bun = Command::new("bun")
        .arg("--no-install")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/check-delta-interop.ts"
        ))
        .arg(source)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = serde_json::to_writer(bun.stdin.take().unwrap(), &vectors);
    let output = bun.wait_with_output()?;
    ensure!(output.status.success(), "OMP cross-decoder failed");
    sent?;
    // Bun already compared every field except the compressed bitstream,
    // which can legitimately vary between zstd versions.
    let payloads: Vec<String> = serde_json::from_slice(&output.stdout)?;
    assert_eq!(payloads.len(), cases.len());
    for (((body, anchor), mut packet), payload) in cases.into_iter().zip(packets).zip(payloads) {
        packet.payload = STANDARD.decode(payload)?.into();
        ensure!(decode(&packet, anchor)? == body, "OMP body mismatch");
        if let Some(base) = anchor {
            assert!(decode(&packet, None).is_err());
            if !base.reply.is_empty() {
                let mut missing = base.clone();
                missing.reply = Bytes::new();
                assert!(decode(&packet, Some(&missing)).is_err());
            }
        }
        packet.len += 1;
        assert!(decode(&packet, anchor).is_err());
        packet.len -= 1;
        packet.sum ^= 1;
        assert!(decode(&packet, anchor).is_err());
        packet.sum ^= 1;
        let mut corrupt = packet.payload.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        packet.payload = corrupt.into();
        assert!(decode(&packet, anchor).is_err());
    }
    Ok(())
}
