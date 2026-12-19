use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use iroh::endpoint::Connection;
use portl_core::delta;
use portl_core::ticket::hash::client_nonce_log_hash;
use portl_core::transport_telemetry::{SCHEMA_VERSION, TARGET as TRANSPORT_TARGET};
use tracing::{instrument, warn};

use crate::AgentState;
use crate::audit;
use crate::meta_handler;
use crate::pipeline::{AcceptanceInput, AcceptanceOutcome, evaluate_offer};
use crate::session::Session;
use crate::session_handler;
use crate::shell_handler;
use crate::stream_io::read_postcard_prefix;
use crate::tcp_handler;
use crate::udp_handler::{self, UdpConnectionContext};
use crate::unix_handler;

const MAX_OFFER_BYTES: usize = 64 * 1024;
const MAX_META_STREAMS: u32 = 64;
const MAX_PREAMBLE_BYTES: usize = 8 * 1024;

#[allow(clippy::too_many_lines)]
#[instrument(skip_all, fields(remote = %connection.remote_id().fmt_short()))]
pub(crate) async fn serve_connection(connection: Connection, state: Arc<AgentState>) -> Result<()> {
    connection.set_max_concurrent_bi_streams(MAX_META_STREAMS.into());

    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .context("accept offer stream")?;
    let offer_bytes = recv
        .read_to_end(MAX_OFFER_BYTES)
        .await
        .context("read offer stream")?;
    let source_id = remote_node_id(&connection);

    let decoded_offer = postcard::from_bytes::<portl_proto::ticket_v1::TicketOffer>(&offer_bytes);
    let (outcome, client_nonce_hash) = if let Ok(offer) = decoded_offer {
        let client_nonce_hash = client_nonce_log_hash(&offer.client_nonce);
        let revocations = state
            .revocations
            .read()
            .map_err(|_| anyhow!("revocations lock poisoned"))?;
        let trust_roots = state
            .trust_roots
            .read()
            .map_err(|_| anyhow!("trust roots lock poisoned"))?;
        let outcome = evaluate_offer(&AcceptanceInput {
            offer: &offer,
            source_id,
            trust_roots: &trust_roots,
            revocations: &revocations,
            now: unix_now_secs()?,
            rate_limit: &state.rate_limit,
            mode: &state.mode,
        });
        (outcome, Some(client_nonce_hash))
    } else {
        tracing::warn!(
            target: TRANSPORT_TARGET,
            event = "transport.ticket_handshake.decode_failed",
            schema_version = SCHEMA_VERSION,
            role = "agent",
            process_id = std::process::id(),
            caller_endpoint_id = %hex::encode(source_id),
            reason = "bad_signature",
        );
        (
            AcceptanceOutcome::Rejected {
                reason: portl_proto::ticket_v1::AckReason::BadSignature,
            },
            None,
        )
    };

    let maybe_session = match &outcome {
        AcceptanceOutcome::Accepted {
            peer_token,
            caps,
            ticket_id,
            ticket_chain_ids,
            ticket_issuer_id,
            ticket_holder_id,
            bearer,
        } => {
            let ack = portl_proto::ticket_v1::TicketAck {
                ok: true,
                reason: None,
                peer_token: Some(*peer_token),
                effective_caps: Some((**caps).clone()),
                server_time: unix_now_secs()?,
            };
            let bytes = postcard::to_stdvec(&ack).context("encode accepted ack")?;
            send.write_all(&bytes).await.context("write accepted ack")?;
            send.finish().context("finish accepted ack")?;
            let session = Session {
                peer_token: *peer_token,
                caps: (**caps).clone(),
                ticket_id: *ticket_id,
                ticket_chain_ids: ticket_chain_ids.clone(),
                caller_endpoint_id: source_id,
                ticket_issuer_id: *ticket_issuer_id,
                ticket_holder_id: *ticket_holder_id,
                bearer: bearer.clone(),
            };
            tracing::info!(
                target: TRANSPORT_TARGET,
                event = "transport.ticket_handshake.accepted",
                schema_version = SCHEMA_VERSION,
                role = "agent",
                process_id = std::process::id(),
                caller_endpoint_id = %hex::encode(source_id),
                server_endpoint_id = %hex::encode(state.self_endpoint_id),
                ticket_id = %hex::encode(ticket_id),
                client_nonce_hash = %client_nonce_hash.map(hex::encode).unwrap_or_default(),
                ticket_issuer_id = %hex::encode(ticket_issuer_id),
                ticket_holder_id = %ticket_holder_id.map(hex::encode).unwrap_or_default(),
            );
            audit::ticket_accepted(&session);
            if source_id != state.self_endpoint_id
                && Some(source_id) != state.watchdog_probe_endpoint_id
            {
                state
                    .network_watchdog
                    .record_inbound_handshake(SystemTime::now());
            }
            state.metrics.tickets_accepted.inc();
            // Track this connection in the registry so
            // `/status/connections` (and the derived
            // `portl_active_connections` gauge) reflect reality.
            // Keyed by `(eid, stable_id)` so N concurrent connections
            // from the same peer coexist.
            Some(session)
        }
        AcceptanceOutcome::Rejected { reason } => {
            tracing::warn!(
                target: TRANSPORT_TARGET,
                event = "transport.ticket_handshake.rejected",
                schema_version = SCHEMA_VERSION,
                role = "agent",
                process_id = std::process::id(),
                caller_endpoint_id = %hex::encode(source_id),
                server_endpoint_id = %hex::encode(state.self_endpoint_id),
                client_nonce_hash = %client_nonce_hash.map(hex::encode).unwrap_or_default(),
                reason = ?reason,
            );
            state
                .metrics
                .tickets_rejected_total
                .get_or_create(&crate::metrics::AckReasonLabel {
                    reason: format!("{reason:?}"),
                })
                .inc();
            let ack = portl_proto::ticket_v1::TicketAck {
                ok: false,
                reason: Some(reason.clone()),
                peer_token: None,
                effective_caps: None,
                server_time: unix_now_secs()?,
            };
            let bytes = postcard::to_stdvec(&ack).context("encode rejected ack")?;
            send.write_all(&bytes).await.context("write rejected ack")?;
            send.finish().context("finish rejected ack")?;
            None
        }
    };

    let Some(session) = maybe_session else {
        connection.closed().await;
        return Ok(());
    };

    let udp_context = Arc::new(UdpConnectionContext::new(state.udp_registry.clone()));
    // Never share anchors across authenticated connections, even on reconnect.
    let delta_session = Arc::new(tcp_handler::DeltaSession::default());
    let conn_key = state.connections.insert(
        source_id,
        connection.clone(),
        session.ticket_issuer_id,
        session.ticket_holder_id,
    );
    let _connection_observer = crate::transport_observer::spawn_connection_observer(
        connection.clone(),
        &session,
        state.self_endpoint_id,
        client_nonce_hash,
    );
    let _conn_registry_guard = ConnectionRegistryGuard {
        connections: state.connections.clone(),
        key: conn_key,
    };

    loop {
        let (send, recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(err) => {
                warn!(?err, "stopping authenticated stream loop");
                return Ok(());
            }
        };

        let connection = connection.clone();
        let session = session.clone();
        let state = Arc::clone(&state);
        let udp_context = Arc::clone(&udp_context);
        let delta_session = Arc::clone(&delta_session);
        tokio::spawn(async move {
            match read_postcard_prefix::<portl_proto::wire::StreamPreamble>(
                recv,
                MAX_PREAMBLE_BYTES,
            )
            .await
            {
                Ok((preamble, recv)) => {
                    let delta_session =
                        (preamble.alpn.as_bytes() == delta::ALPN).then_some(delta_session);
                    let result = match preamble.alpn.as_str() {
                        value
                            if value
                                == String::from_utf8_lossy(portl_proto::meta_v1::ALPN_META_V1) =>
                        {
                            meta_handler::serve_stream(
                                connection, session, state, send, recv, preamble,
                            )
                            .await
                        }
                        value
                            if value
                                == String::from_utf8_lossy(
                                    portl_proto::shell_v1::ALPN_SHELL_V1,
                                ) =>
                        {
                            if let Err(error) = crate::alpn_allowed_in_mode(&state.mode, value) {
                                connection.close(0x1004u32.into(), error.as_bytes());
                                Ok(())
                            } else {
                                state.metrics.shell_sessions_opened.inc();
                                shell_handler::serve_stream(
                                    connection, session, state, send, recv, preamble,
                                )
                                .await
                            }
                        }
                        value
                            if value
                                == String::from_utf8_lossy(
                                    portl_proto::session_v1::ALPN_SESSION_V1,
                                ) =>
                        {
                            if let Err(error) = crate::alpn_allowed_in_mode(&state.mode, value) {
                                connection.close(0x1004u32.into(), error.as_bytes());
                                Ok(())
                            } else {
                                session_handler::serve_stream(
                                    connection, session, state, send, recv, preamble,
                                )
                                .await
                            }
                        }
                        value
                            if value
                                == String::from_utf8_lossy(portl_proto::tcp_v1::ALPN_TCP_V1) =>
                        {
                            state.metrics.tcp_streams_opened.inc();
                            match &state.mode {
                                crate::AgentMode::Listener => {
                                    tcp_handler::serve_stream(
                                        connection, session, send, recv, preamble, None,
                                    )
                                    .await
                                }
                                crate::AgentMode::Gateway { .. } => {
                                    crate::gateway::serve_stream(
                                        connection, session, state, send, recv, preamble,
                                    )
                                    .await
                                }
                            }
                        }
                        value
                            if value.as_bytes() == portl_proto::tcp_v2::ALPN_TCP_V2
                                || value.as_bytes() == delta::ALPN =>
                        {
                            if let Err(error) = crate::alpn_allowed_in_mode(&state.mode, value) {
                                connection.close(0x1004u32.into(), error.as_bytes());
                                Ok(())
                            } else {
                                state.metrics.tcp_streams_opened.inc();
                                tcp_handler::serve_stream(
                                    connection,
                                    session,
                                    send,
                                    recv,
                                    preamble,
                                    delta_session.as_deref(),
                                )
                                .await
                            }
                        }
                        value
                            if value
                                == String::from_utf8_lossy(portl_proto::udp_v1::ALPN_UDP_V1) =>
                        {
                            if let Err(error) = crate::alpn_allowed_in_mode(&state.mode, value) {
                                connection.close(0x1004u32.into(), error.as_bytes());
                                Ok(())
                            } else {
                                state.metrics.udp_sessions_opened.inc();
                                udp_handler::serve_stream(
                                    connection,
                                    session,
                                    state,
                                    send,
                                    recv,
                                    preamble,
                                    udp_context,
                                )
                                .await
                            }
                        }
                        value
                            if value
                                == String::from_utf8_lossy(portl_proto::unix_v1::ALPN_UNIX_V1) =>
                        {
                            if let Err(error) = crate::alpn_allowed_in_mode(&state.mode, value) {
                                connection.close(0x1004u32.into(), error.as_bytes());
                                Ok(())
                            } else {
                                state.metrics.unix_streams_opened.inc();
                                unix_handler::serve_stream(
                                    connection, session, state, send, recv, preamble,
                                )
                                .await
                            }
                        }
                        _ => {
                            connection.close(0x1003u32.into(), b"version mismatch");
                            Ok(())
                        }
                    };
                    if let Err(err) = result {
                        tracing::debug!(%err, "authenticated stream error");
                    }
                }
                Err(err) => tracing::debug!(%err, "failed to parse stream preamble"),
            }
        });
    }
}

fn unix_now_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before unix epoch")?
        .as_secs())
}

/// Drop the per-connection entry from `ConnectionRegistry` when the
/// authenticated stream loop exits, regardless of whether it exited
/// cleanly or via an error. The `active_connections` gauge is
/// derived from `registry.len()` at scrape time, so no manual
/// accounting is needed here.
struct ConnectionRegistryGuard {
    connections: crate::conn_registry::ConnectionRegistry,
    key: crate::conn_registry::ConnKey,
}

impl Drop for ConnectionRegistryGuard {
    fn drop(&mut self) {
        self.connections.remove(&self.key);
    }
}

fn remote_node_id(connection: &Connection) -> [u8; 32] {
    *connection.remote_id().as_bytes()
}
