use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::{Connection, SendStream};
use portl_core::runtime::slow_task;
use tracing::instrument;

use crate::AgentState;
use crate::session::Session;
use crate::stream_io::BufferedRecv;

const MAX_META_BYTES: usize = 64 * 1024;

#[instrument(skip_all)]
pub(crate) async fn serve_stream(
    connection: Connection,
    session: Session,
    state: Arc<AgentState>,
    mut send: SendStream,
    mut recv: BufferedRecv,
    preamble: portl_proto::wire::StreamPreamble,
) -> Result<()> {
    if preamble.peer_token != session.peer_token
        || preamble.alpn != String::from_utf8_lossy(portl_proto::meta_v1::ALPN_META_V1)
    {
        connection.close(0x1001u32.into(), b"policy denied");
        bail!("policy denied");
    }

    let req = recv
        .read_frame::<portl_proto::meta_v1::MetaReq>(MAX_META_BYTES)
        .await?
        .context("missing meta request")?;

    let op = meta_req_name(&req);
    let response = match req {
        portl_proto::meta_v1::MetaReq::Ping { .. } => {
            if meta_caps(&session).is_some_and(|caps| caps.ping) {
                portl_proto::meta_v1::MetaResp::Pong {
                    t_server_us: unix_now_micros()?,
                }
            } else {
                cap_denied("meta ping not allowed")
            }
        }
        portl_proto::meta_v1::MetaReq::Info => {
            if meta_caps(&session).is_some_and(|caps| caps.info) {
                portl_proto::meta_v1::MetaResp::Info {
                    agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                    supported_alpns: supported_alpns(&state.mode),
                    uptime_s: state.started_at.elapsed().as_secs(),
                    hostname: hostname(),
                    os: std::env::consts::OS.to_owned(),
                    tags: Vec::new(),
                }
            } else {
                cap_denied("meta info not allowed")
            }
        }
        portl_proto::meta_v1::MetaReq::PublishRevocations { items } => {
            publish_revocations(Arc::clone(&state), session.clone(), items).await
        }
    };

    crate::metrics::record_meta_request(op, meta_resp_outcome(&response));

    let encoded = postcard::to_stdvec(&response).context("encode meta response")?;
    send.write_all(&encoded)
        .await
        .context("write meta response")?;
    send.finish().context("finish meta response")?;
    Ok(())
}

fn supported_alpns(mode: &crate::AgentMode) -> Vec<String> {
    let mut alpns = vec![
        String::from_utf8_lossy(portl_proto::ticket_v1::ALPN_TICKET_V1).into(),
        String::from_utf8_lossy(portl_proto::meta_v1::ALPN_META_V1).into(),
        String::from_utf8_lossy(portl_proto::shell_v1::ALPN_SHELL_V1).into(),
        String::from_utf8_lossy(portl_proto::tcp_v1::ALPN_TCP_V1).into(),
        String::from_utf8_lossy(portl_proto::udp_v1::ALPN_UDP_V1).into(),
    ];
    if matches!(mode, crate::AgentMode::Listener) {
        alpns.push(String::from_utf8_lossy(portl_proto::tcp_v2::ALPN_TCP_V2).into());
        alpns.push(String::from_utf8_lossy(portl_core::delta::ALPN_V2).into());
        alpns.push(String::from_utf8_lossy(portl_core::delta::ALPN_V3).into());
    }
    alpns
}

fn meta_req_name(req: &portl_proto::meta_v1::MetaReq) -> &'static str {
    match req {
        portl_proto::meta_v1::MetaReq::Ping { .. } => "ping",
        portl_proto::meta_v1::MetaReq::Info => "info",
        portl_proto::meta_v1::MetaReq::PublishRevocations { .. } => "publish_revocations",
    }
}

fn meta_resp_outcome(resp: &portl_proto::meta_v1::MetaResp) -> &'static str {
    match resp {
        portl_proto::meta_v1::MetaResp::Error(error) => match error.kind {
            portl_proto::error::ErrorKind::CapDenied => "cap_denied",
            _ => "error",
        },
        _ => "success",
    }
}

fn meta_caps(session: &Session) -> Option<&portl_core::ticket::schema::MetaCaps> {
    session.caps.meta.as_ref()
}

/// Per-design (`070-security.md §10.9`) max records a single
/// `PublishRevocations` request may carry.
const MAX_PUBLISH_ITEMS: usize = 1000;

async fn publish_revocations(
    state: Arc<AgentState>,
    session: Session,
    items: Vec<Vec<u8>>,
) -> portl_proto::meta_v1::MetaResp {
    // Authorization: requires that the caller's ticket granted the
    // `meta.info` capability. `meta.info` is the closest v0.1 cap
    // that exposes operator-level meta functionality; narrower
    // delegates (e.g. shell-only) must NOT be able to mutate the
    // revocation set. A future ticket schema bump will add a
    // dedicated `meta.publish_revocations` bit.
    if !meta_caps(&session).is_some_and(|caps| caps.info) {
        return cap_denied("publish revocations requires meta.info capability");
    }

    if items.len() > MAX_PUBLISH_ITEMS {
        return portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
            kind: portl_proto::error::ErrorKind::RateLimited,
            message: format!(
                "batch exceeds {MAX_PUBLISH_ITEMS} records; split into smaller requests"
            ),
            retry_after_ms: Some(1_000),
        });
    }

    let now = match unix_now_secs() {
        Ok(value) => value,
        Err(err) => {
            return portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
                kind: portl_proto::error::ErrorKind::InternalError,
                message: format!("unix time unavailable: {err}"),
                retry_after_ms: None,
            });
        }
    };

    let mut accepted: u32 = 0;
    let mut rejected: Vec<(Vec<u8>, String)> = Vec::new();
    let caller_hex = hex::encode(session.caller_endpoint_id);
    let mut batch = Vec::new();
    for raw in items {
        let Ok(id) = <[u8; 16]>::try_from(raw.as_slice()) else {
            rejected.push((raw, "ticket_id must be 16 bytes".to_owned()));
            continue;
        };
        accepted = accepted.saturating_add(1);
        batch.push(crate::revocations::RevocationRecord::new(
            id,
            format!("meta_publish_from_{caller_hex}"),
            now,
            None,
        ));
    }

    let append = slow_task(
        "publish_revocations_append",
        tokio::task::spawn_blocking(move || {
            let mut revocations = state.revocations.write().map_err(|_| {
                crate::revocations::AppendError::Io(anyhow!("revocations lock poisoned"))
            })?;
            revocations.append_batch_atomic(batch)
        }),
    )
    .await;

    match append {
        Ok(Ok(_)) => portl_proto::meta_v1::MetaResp::PublishedRevocations { accepted, rejected },
        Ok(Err(crate::revocations::AppendError::SizeCeilingExceeded {
            max_bytes,
            current_bytes,
            append_bytes,
        })) => portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
            kind: portl_proto::error::ErrorKind::ResourceExhausted,
            message: format!(
                "revocations.jsonl ceiling exceeded: current={current_bytes} append={append_bytes} max={max_bytes}"
            ),
            retry_after_ms: None,
        }),
        Ok(Err(err)) => {
            tracing::warn!(?err, "append revocations after publish");
            portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
                kind: portl_proto::error::ErrorKind::InternalError,
                message: format!("append revocations: {err}"),
                retry_after_ms: None,
            })
        }
        Err(err) => {
            tracing::warn!(?err, "publish revocations task panicked");
            portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
                kind: portl_proto::error::ErrorKind::InternalError,
                message: format!("append revocations task: {err}"),
                retry_after_ms: None,
            })
        }
    }
}

fn unix_now_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before unix epoch")?
        .as_secs())
}

fn cap_denied(message: &str) -> portl_proto::meta_v1::MetaResp {
    portl_proto::meta_v1::MetaResp::Error(portl_proto::error::Error {
        kind: portl_proto::error::ErrorKind::CapDenied,
        message: message.to_owned(),
        retry_after_ms: None,
    })
}

fn unix_now_micros() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before unix epoch")?
        .as_micros()
        .try_into()
        .context("micros overflow u64")
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    use super::supported_alpns;
    use crate::AgentMode;

    #[test]
    fn only_listeners_advertise_tcp_delta() {
        let gateway = AgentMode::Gateway {
            upstream_url: "http://slicer.test:8080".to_owned(),
            upstream_host: "slicer.test".to_owned(),
            upstream_port: 8080,
        };
        let listener = supported_alpns(&AgentMode::Listener);
        assert!(!listener.iter().any(|alpn| alpn == "portl/tcp-delta/v1"));
        let gateway = supported_alpns(&gateway);
        for alpn in [portl_core::delta::ALPN_V2, portl_core::delta::ALPN_V3] {
            let delta = String::from_utf8_lossy(alpn).into_owned();
            assert!(listener.contains(&delta));
            assert!(!gateway.contains(&delta));
        }
    }
}
