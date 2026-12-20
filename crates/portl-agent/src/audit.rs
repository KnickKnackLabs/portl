//! Audit logging helpers.
//!
//! Security note: never log passphrases or full argv vectors. Exec audit
//! records intentionally include only `argv[0]` because later arguments may
//! carry secrets.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use tracing::Level;
use tracing_appender::rolling::RollingFileAppender;
use tracing_subscriber::{EnvFilter, prelude::*};

use crate::session::Session;

static AUDIT_INIT: OnceLock<()> = OnceLock::new();
static SHELL_EXIT_AUDIT_FILE: OnceLock<Option<Mutex<File>>> = OnceLock::new();

pub(crate) fn init() {
    let () = *AUDIT_INIT.get_or_init(|| {
        let _ = SHELL_EXIT_AUDIT_FILE.get_or_init(init_shell_exit_audit_file);
        // Default to INFO for the agent's own crates and WARN for
        // noisy deps (iroh / quinn / rustls / h2 / hickory / pkarr).
        // Operators override via `RUST_LOG` env var as usual.
        // Without this, tracing_subscriber defaults to TRACE which
        // is unusable in production.
        let default_filter = default_filter_directive();
        let filter = format!(
            "{},{}",
            filter_directive(default_filter),
            portl_core::proxy::CREDENTIAL_SAFE_LOG_DIRECTIVE
        );
        let env_filter =
            EnvFilter::try_new(&filter).unwrap_or_else(|_| EnvFilter::new(default_filter));

        #[cfg(target_os = "linux")]
        {
            if let Ok(layer) = tracing_journald::layer() {
                if let Some(writer) = json_file_writer(portl_core::diagnostics::LogKind::Agent) {
                    let file_layer = tracing_subscriber::fmt::layer()
                        .json()
                        .with_ansi(false)
                        .with_writer(writer)
                        .with_filter(EnvFilter::new(file_filter_directive()));
                    let _ = tracing_subscriber::registry()
                        .with(layer.with_filter(env_filter))
                        .with(file_layer)
                        .try_init();
                } else {
                    let _ = tracing_subscriber::registry()
                        .with(layer.with_filter(env_filter))
                        .try_init();
                }
                return;
            }
        }

        let stderr_layer = tracing_subscriber::fmt::layer().with_filter(env_filter);
        if let Some(writer) = json_file_writer(portl_core::diagnostics::LogKind::Agent) {
            let file_layer = tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(writer)
                .with_filter(EnvFilter::new(file_filter_directive()));
            let _ = tracing_subscriber::registry()
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
        } else {
            let _ = tracing_subscriber::registry().with(stderr_layer).try_init();
        }
    });
}

fn json_file_writer(kind: portl_core::diagnostics::LogKind) -> Option<RollingFileAppender> {
    if !portl_core::diagnostics::file_logs_enabled() {
        return None;
    }
    let path = portl_core::diagnostics::log_path(kind);
    if let Err(err) = portl_core::diagnostics::ensure_log_file_ready(&path) {
        eprintln!(
            "warning: could not initialize Portl file log {}: {err:#}",
            path.display()
        );
        return None;
    }
    let parent = path.parent()?;
    let file_name = path.file_name()?.to_str()?;
    Some(tracing_appender::rolling::never(parent, file_name))
}

fn default_filter_directive() -> &'static str {
    "info,\
            portl_transport=off,\
            iroh=warn,iroh_net=warn,iroh_quinn=warn,iroh_relay=warn,\
            iroh_base=warn,iroh_dns=warn,\
            quinn=warn,quinn_proto=warn,quinn_udp=warn,\
            rustls=warn,h2=warn,hickory_proto=warn,hickory_resolver=warn,\
            pkarr=warn,mainline=warn,portmapper=warn,netwatch=warn"
}

fn file_filter_directive() -> &'static str {
    "portl_agent=info,portl_core=info,portl_cli=info,portl_transport=info,iroh=warn,quinn=warn,rustls=warn,h2=warn"
}

fn filter_directive(default_filter: &str) -> String {
    std::env::var("PORTL_LOG")
        .or_else(|_| std::env::var("RUST_LOG"))
        .unwrap_or_else(|_| default_filter.to_owned())
}

pub(crate) fn ticket_accepted(session: &Session) {
    tracing::event!(
        Level::INFO,
        event = "audit.ticket_accepted",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_issuer_id = %hex::encode(session.ticket_issuer_id),
        ticket_holder_id = %session.ticket_holder_id.map(hex::encode).unwrap_or_default(),
        ticket_id = %hex::encode(session.ticket_id),
    );
}

pub(crate) fn shell_start(
    session: &Session,
    session_id: &str,
    mode: &'static str,
    pid: u32,
    user: Option<&str>,
    argv: Option<&Vec<String>>,
) {
    tracing::event!(
        Level::INFO,
        event = "audit.shell_start",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        session_id = session_id,
        pid,
        mode,
        shell_user = user.unwrap_or(""),
        shell_argv0 = argv.and_then(|argv| argv.first()).map_or("", String::as_str),
    );
}

/// Emit an `audit.shell_reject` record when a shell/exec request is
/// refused before spawn. `reason` is one of the enumerated strings
/// defined in spec 150 §3.2 (`path_probe_failed`, `uid_lookup_failed`,
/// `user_switch_refused`, `pty_allocation_failed`, `caps_denied`,
/// `argv_empty`).
pub(crate) fn shell_reject(session: &Session, reason: &'static str) {
    tracing::event!(
        Level::INFO,
        event = "audit.shell_reject",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        reason = reason,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn session_event(
    session: &Session,
    event_name: &'static str,
    provider: Option<&str>,
    session_name: Option<&str>,
    operation: &'static str,
    user: Option<&str>,
    cwd: Option<&str>,
    argv: Option<&Vec<String>>,
) {
    tracing::event!(
        Level::INFO,
        event = event_name,
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        provider = provider.unwrap_or(""),
        session_name = session_name.unwrap_or(""),
        operation,
        session_user = user.unwrap_or(""),
        session_cwd = cwd.unwrap_or(""),
        session_argv0 = argv.and_then(|argv| argv.first()).map_or("", String::as_str),
    );
}

pub(crate) fn session_reject(session: &Session, operation: &'static str, reason: &str) {
    tracing::event!(
        Level::INFO,
        event = "audit.session_reject",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        operation,
        reason,
    );
}

pub(crate) fn shell_exit_raw(
    ticket_id: [u8; 16],
    caller_endpoint_id: [u8; 32],
    session_id: &str,
    pid: u32,
    exit_code: i32,
    duration_ms: u64,
) {
    tracing::event!(
        Level::INFO,
        event = "audit.shell_exit",
        caller_endpoint_id = %hex::encode(caller_endpoint_id),
        ticket_id = %hex::encode(ticket_id),
        session_id = session_id,
        pid,
        exit_code,
        duration_ms,
    );

    if let Some(file) = SHELL_EXIT_AUDIT_FILE
        .get_or_init(init_shell_exit_audit_file)
        .as_ref()
    {
        let mut file = file.lock().expect("shell exit audit file mutex");
        let _ = writeln!(
            file,
            "{{\"event\":\"audit.shell_exit\",\"caller_endpoint_id\":\"{}\",\"ticket_id\":\"{}\",\"session_id\":\"{}\",\"pid\":{},\"exit_code\":{},\"duration_ms\":{}}}",
            hex::encode(caller_endpoint_id),
            hex::encode(ticket_id),
            session_id,
            pid,
            exit_code,
            duration_ms,
        );
        let _ = file.flush();
    }
}

pub(crate) fn sync_shell_exit_records() {
    if let Some(file) = SHELL_EXIT_AUDIT_FILE
        .get_or_init(init_shell_exit_audit_file)
        .as_ref()
    {
        let file = file.lock().expect("shell exit audit file mutex");
        let _ = file.sync_all();
    }
}

fn init_shell_exit_audit_file() -> Option<Mutex<File>> {
    let path = std::env::var_os("PORTL_AUDIT_SHELL_EXIT_PATH").map(PathBuf::from)?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()?;
    Some(Mutex::new(file))
}

pub(crate) fn ssh_agent_forward_enabled(session: &Session, remote_socket_path: &str) {
    tracing::event!(
        Level::INFO,
        event = "audit.ssh_agent_forward_enabled",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        remote_socket_path,
    );
}

/// A successful dial needs a matching disconnect even if setup or forwarding
/// is cancelled before the peer receives its acknowledgement.
#[must_use = "keep the audit guard for the lifetime of the TCP connection"]
pub(crate) struct TcpConnection<'a> {
    session: &'a Session,
    host: &'a str,
    port: u16,
}

pub(crate) fn tcp_connect<'a>(session: &'a Session, host: &'a str, port: u16) -> TcpConnection<'a> {
    tracing::event!(
        Level::INFO,
        event = "audit.tcp_connect",
        caller_endpoint_id = %hex::encode(session.caller_endpoint_id),
        ticket_id = %hex::encode(session.ticket_id),
        tcp_host = host,
        tcp_port = port,
    );
    TcpConnection {
        session,
        host,
        port,
    }
}

impl Drop for TcpConnection<'_> {
    fn drop(&mut self) {
        tracing::event!(
            Level::INFO,
            event = "audit.tcp_disconnect",
            caller_endpoint_id = %hex::encode(self.session.caller_endpoint_id),
            ticket_id = %hex::encode(self.session.ticket_id),
            tcp_host = self.host,
            tcp_port = self.port,
        );
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use std::ffi::OsString;
    use std::sync::{LazyLock, Mutex};

    static ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    #[test]
    fn portl_log_takes_precedence_over_rust_log() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        let old_portl = std::env::var_os("PORTL_LOG");
        let old_rust = std::env::var_os("RUST_LOG");
        unsafe {
            std::env::set_var("PORTL_LOG", "portl_agent=debug");
            std::env::set_var("RUST_LOG", "portl_agent=trace");
        }

        assert_eq!(super::filter_directive("warn"), "portl_agent=debug");

        restore_env("PORTL_LOG", old_portl);
        restore_env("RUST_LOG", old_rust);
    }

    #[test]
    fn agent_log_path_uses_portl_home_logs_dir() {
        let path = portl_core::diagnostics::log_path(portl_core::diagnostics::LogKind::Agent);
        assert!(path.ends_with("logs/agent.ndjson"));
    }

    #[test]
    fn file_filter_includes_transport_telemetry() {
        assert!(super::file_filter_directive().contains("portl_transport=info"));
    }

    #[test]
    fn default_filter_disables_transport_telemetry_for_journald_and_stderr() {
        assert!(super::default_filter_directive().contains("portl_transport=off"));
    }

    fn restore_env(name: &str, value: Option<OsString>) {
        unsafe {
            if let Some(value) = value {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
    }
}
