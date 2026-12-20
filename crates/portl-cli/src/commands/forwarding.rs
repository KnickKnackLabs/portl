use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use iroh::endpoint::{ClosedStream, Connection, ConnectionError, ReadError, WriteError};
use portl_core::delta;
use portl_core::net::PeerSession;
use portl_core::net::tcp_bridge::{PendingTcp, forward_tcp};
use portl_core::net::tcp_client::{
    DeltaMode, TcpForwardStats, TcpRequestRejected, delta_version, open_delta_tcp,
};
use portl_core::net::{
    LocalUdpForwardHandle, LocalUnixForwardListener, UnixListenControl,
    bind_local_forward_listener, bind_local_unix_listener, open_tcp, open_udp, open_unix,
    open_unix_listen,
    run_local_forward_with_listener_quiet as run_local_tcp_forward_with_listener_quiet,
    run_local_unix_forward_with_listener_quiet, run_unix_reverse_forwards_quiet,
};
use portl_core::ticket::schema::{Capabilities, PortRule};
use portl_core::transport_telemetry::PathKind;
use portl_proto::udp_v1::UdpBind;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{Semaphore, watch};

use crate::commands::network_lifecycle::{self, Backoff};
use crate::commands::peer_resolve::ConnectedPeer;
use crate::commands::stream_io::forward_stream;
use crate::commands::{socket, socks, tcp, udp};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ForwardingArgs {
    pub(crate) local: Vec<String>,
    pub(crate) remote: Vec<String>,
}

impl ForwardingArgs {
    pub(crate) fn is_empty(&self) -> bool {
        self.local.is_empty() && self.remote.is_empty()
    }

    pub(crate) fn parse(&self, peer: &str, source_label: &str) -> Result<ForwardPlan> {
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        let mut unix_l = Vec::new();
        let mut unix_r = Vec::new();

        for spec in &self.local {
            if looks_like_unix_socket_spec(spec) {
                unix_l.push(spec.clone());
            } else if spec.ends_with("/udp") {
                udp.push(udp::parse_local_spec(spec)?);
            } else if spec.ends_with("/delta") {
                bail!("/delta is only supported by portl tcp -L");
            } else {
                tcp.push(tcp::parse_local_spec(spec)?);
            }
        }

        for spec in &self.remote {
            if looks_like_unix_socket_spec(spec) {
                unix_r.push(spec.clone());
            } else {
                bail!(
                    "TCP/UDP -R forwarding is not supported yet; use Unix socket -R or an explicit portl socket command"
                );
            }
        }

        let unix = if unix_l.is_empty() && unix_r.is_empty() {
            Vec::new()
        } else {
            socket::parse_new_socket_modes(peer, source_label, &unix_l, &unix_r, false)?
        };

        Ok(ForwardPlan {
            tcp,
            udp,
            unix,
            ..ForwardPlan::default()
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ForwardPlan {
    pub(crate) tcp: Vec<tcp::LocalForwardSpec>,
    pub(crate) dynamic: Vec<socks::DynamicForwardSpec>,
    pub(crate) udp: Vec<udp::LocalForwardSpec>,
    pub(crate) unix: Vec<socket::SocketMode>,
}

impl ForwardPlan {
    pub(crate) fn is_empty(&self) -> bool {
        self.tcp.is_empty()
            && self.dynamic.is_empty()
            && self.udp.is_empty()
            && self.unix.is_empty()
    }

    pub(crate) fn augment_caps(&self, caps: &mut Capabilities) {
        if !self.tcp.is_empty() || !self.dynamic.is_empty() {
            caps.presence |= 0b0000_0010;
            let rules = caps.tcp.get_or_insert_with(Vec::new);
            rules.push(PortRule {
                host_glob: "*".to_owned(),
                port_min: 1,
                port_max: u16::MAX,
            });
            sort_dedup_port_rules(rules);
        }
        if !self.udp.is_empty() {
            caps.presence |= 0b0000_0100;
            let rules = caps.udp.get_or_insert_with(Vec::new);
            rules.push(PortRule {
                host_glob: "*".to_owned(),
                port_min: 1,
                port_max: u16::MAX,
            });
            sort_dedup_port_rules(rules);
        }
        if !self.unix.is_empty() {
            let unix_caps = socket::socket_caps_for_modes(&self.unix)
                .unix
                .expect("socket caps contain unix caps");
            caps.presence |= 0b0100_0000;
            let target = caps
                .unix
                .get_or_insert_with(|| portl_core::ticket::schema::UnixCaps {
                    connect: Vec::new(),
                    listen: Vec::new(),
                });
            target.connect.extend(unix_caps.connect);
            target.listen.extend(unix_caps.listen);
            target.connect.sort_by(|a, b| a.path.cmp(&b.path));
            target.connect.dedup_by(|a, b| a.path == b.path);
            target.listen.sort_by(|a, b| a.path.cmp(&b.path));
            target.listen.dedup_by(|a, b| a.path == b.path);
        }
    }

    #[allow(clippy::format_push_string)]
    pub(crate) fn render_summary(&self, peer: &str, source_label: &str) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut out = format!("Forwarding through {peer}\n");
        if !self.tcp.is_empty() {
            out.push_str("\nTCP ports:\n");
            let width = self
                .tcp
                .iter()
                .map(|spec| spec.local_addr().len())
                .max()
                .unwrap_or(0);
            for spec in &self.tcp {
                out.push_str(&format!(
                    "  -L  {local:<width$} -> {peer}:{}:{}\n",
                    spec.remote_host,
                    spec.remote_port,
                    local = spec.local_addr(),
                ));
            }
        }
        if !self.dynamic.is_empty() {
            out.push_str("\nSOCKS5 proxies (no auth, CONNECT only):\n");
            for spec in &self.dynamic {
                out.push_str(&format!(
                    "  -D  {} -> {peer}:requested destination (remote DNS)\n",
                    spec.local_addr(),
                ));
            }
        }
        if !self.udp.is_empty() {
            out.push_str("\nUDP ports:\n");
            let width = self
                .udp
                .iter()
                .map(|spec| spec.local_addr().len())
                .max()
                .unwrap_or(0);
            for spec in &self.udp {
                out.push_str(&format!(
                    "  -L  {local:<width$} -> {peer}:{}:{}\n",
                    spec.remote_host,
                    spec.remote_port,
                    local = spec.local_addr(),
                ));
            }
        }
        if !self.unix.is_empty() {
            out.push_str("\nUnix sockets:\n");
            for (index, mode) in self.unix.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                match mode {
                    socket::SocketMode::Connect {
                        local,
                        remote,
                        generated,
                        ..
                    } => {
                        let label = if *generated {
                            "generated local socket"
                        } else {
                            "explicit local socket"
                        };
                        out.push_str(&format!(
                            "  -L  {source_label}:{local}\n      -> {peer}:{remote}\n      {label}\n"
                        ));
                    }
                    socket::SocketMode::Listen {
                        remote,
                        local,
                        generated,
                        ..
                    } => {
                        let label = if *generated {
                            "generated remote socket"
                        } else {
                            "explicit remote socket"
                        };
                        out.push_str(&format!(
                            "  -R  {peer}:{remote}\n      -> {source_label}:{local}\n      {label}\n"
                        ));
                    }
                }
            }
        }
        out.push_str("\nWaiting for forwarded connections. Press Ctrl-C to stop.\n");
        out
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn start(&self, connected: &ConnectedPeer) -> Result<ForwardRuntime> {
        self.start_with_options(connected, ForwardStartOptions::default())
            .await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn start_for_attach(
        &self,
        connected: &ConnectedPeer,
    ) -> Result<ForwardRuntime> {
        self.start_resilient(Some(connected), true).await
    }

    pub(crate) fn cleanup_attach_local_unix_sockets(&self) {
        for mode in &self.unix {
            if let socket::SocketMode::Connect { local, .. } = mode {
                cleanup_unix_socket_paths(&[PathBuf::from(local)]);
            }
        }
    }

    pub(crate) async fn start_persistent(&self) -> Result<ForwardRuntime> {
        self.start_resilient(None, false).await
    }

    #[allow(clippy::too_many_lines)]
    async fn start_resilient(
        &self,
        connected: Option<&ConnectedPeer>,
        cleanup_explicit: bool,
    ) -> Result<ForwardRuntime> {
        let wants_delta = self.tcp.iter().any(|spec| spec.delta);
        let (peer_tx, peer_rx) =
            watch::channel(connected.map(|peer| ForwardPeer::new(peer, 0, wants_delta)));
        let mut runtime = ForwardRuntime {
            tasks: Vec::new(),
            listen_controls: Vec::new(),
            peer_tx: Some(peer_tx),
            wants_delta,
            generation: 0,
            cleanup_unix_paths: Vec::new(),
        };
        let mut tcp_listeners = Vec::new();
        let mut dynamic_listeners = Vec::new();
        let mut udp_forwards = Vec::new();
        let mut unix_listeners = Vec::new();
        let mut unix_reverse = Vec::new();

        // Bind everything before spawning. A later bind failure drops all earlier
        // listeners immediately, rather than detaching their tasks.
        for spec in &self.tcp {
            let listener = if spec.delta {
                TcpListener::bind(spec.local_addr())
                    .await
                    .context("bind local /delta listener")?
            } else {
                bind_local_forward_listener(&spec.local_addr()).await?
            };
            tcp_listeners.push((spec.clone(), listener));
        }
        for spec in &self.dynamic {
            let listener = bind_local_forward_listener(&spec.local_addr()).await?;
            dynamic_listeners.push((spec.clone(), listener));
        }
        for spec in &self.udp {
            udp_forwards.push((
                spec.clone(),
                LocalUdpForwardHandle::bind(&spec.local_addr())?,
            ));
        }
        for mode in &self.unix {
            match mode {
                socket::SocketMode::Connect {
                    local,
                    remote,
                    cleanup,
                    generated,
                } => {
                    if *generated {
                        socket::ensure_generated_socket_parent(local, "portl-to-")?;
                    }
                    let cleanup = *cleanup || (cleanup_explicit && !*generated);
                    let listener = bind_local_unix_listener(local, cleanup)?;
                    if cleanup {
                        runtime.cleanup_unix_paths.push(PathBuf::from(local));
                    }
                    unix_listeners.push((local.clone(), remote.clone(), listener));
                }
                socket::SocketMode::Listen {
                    remote,
                    local,
                    cleanup,
                    generated,
                } => {
                    unix_reverse.push((
                        remote.clone(),
                        local.clone(),
                        *cleanup || (cleanup_explicit && !*generated),
                    ));
                }
            }
        }
        for (spec, listener) in tcp_listeners {
            runtime
                .tasks
                .push(tokio::spawn(run_resilient_tcp_forward_listener(
                    listener,
                    peer_rx.clone(),
                    spec.local_addr(),
                    spec.remote_host,
                    spec.remote_port,
                    spec.delta,
                )));
        }
        for (spec, listener) in dynamic_listeners {
            runtime
                .tasks
                .push(tokio::spawn(run_resilient_socks_listener(
                    listener,
                    peer_rx.clone(),
                    spec.local_addr(),
                )));
        }
        for (spec, forward) in udp_forwards {
            runtime.tasks.push(tokio::spawn(run_resilient_udp_forward(
                forward,
                peer_rx.clone(),
                spec,
            )));
        }
        for (local, remote, listener) in unix_listeners {
            runtime
                .tasks
                .push(tokio::spawn(run_resilient_unix_forward_listener(
                    listener,
                    peer_rx.clone(),
                    local,
                    remote,
                )));
        }
        if !unix_reverse.is_empty() {
            runtime
                .tasks
                .push(tokio::spawn(run_resilient_unix_reverse_forward(
                    peer_rx,
                    unix_reverse,
                )));
        }
        Ok(runtime)
    }

    #[allow(clippy::too_many_lines)]
    async fn start_with_options(
        &self,
        connected: &ConnectedPeer,
        options: ForwardStartOptions,
    ) -> Result<ForwardRuntime> {
        let mut tcp_forwards = Vec::new();
        let mut dynamic_listeners = Vec::new();
        let mut udp_forwards = Vec::new();
        let mut unix_connects = Vec::new();
        let mut unix_listens = Vec::new();

        for spec in &self.tcp {
            let local_addr = spec.local_addr();
            let listener = bind_local_forward_listener(&local_addr).await?;
            tcp_forwards.push((
                listener,
                local_addr,
                spec.remote_host.clone(),
                spec.remote_port,
            ));
        }

        for spec in &self.dynamic {
            let local_addr = spec.local_addr();
            let listener = bind_local_forward_listener(&local_addr).await?;
            dynamic_listeners.push((listener, local_addr));
        }

        for spec in &self.udp {
            let forward = LocalUdpForwardHandle::bind(&spec.local_addr())?;
            udp_forwards.push((spec.clone(), forward));
        }

        for mode in &self.unix {
            match mode {
                socket::SocketMode::Connect {
                    local,
                    remote,
                    cleanup,
                    generated,
                } => {
                    if *generated {
                        socket::ensure_generated_socket_parent(local, "portl-to-")?;
                    }
                    let cleanup =
                        *cleanup || (options.cleanup_explicit_unix_sockets && !*generated);
                    let listener = bind_local_unix_listener(local, cleanup)?;
                    unix_connects.push((listener, local.clone(), remote.clone()));
                }
                socket::SocketMode::Listen {
                    remote,
                    local,
                    cleanup,
                    generated,
                } => {
                    let cleanup =
                        *cleanup || (options.cleanup_explicit_unix_sockets && !*generated);
                    unix_listens.push((remote.clone(), local.clone(), cleanup));
                }
            }
        }

        let mut udp_ready = Vec::new();
        for (spec, forward) in udp_forwards {
            let control = open_udp(
                &connected.connection,
                &connected.session,
                forward.session_id(),
                vec![UdpBind {
                    local_port_range: (spec.local_port, spec.local_port),
                    target_host: spec.remote_host.clone(),
                    target_port_range: (spec.remote_port, spec.remote_port),
                }],
            )
            .await?;
            udp_ready.push((spec, forward, control));
        }

        let mut listen_controls = Vec::new();
        let mut reverse_forwards = Vec::new();
        for (remote, local, cleanup) in unix_listens {
            let control =
                open_unix_listen(&connected.connection, &connected.session, &remote, cleanup)
                    .await?;
            listen_controls.push(control);
            reverse_forwards.push((remote, local));
        }

        let mut tasks = Vec::new();
        for (listener, local_addr, remote_host, remote_port) in tcp_forwards {
            let connection = connected.connection.clone();
            let session = connected.session.clone();
            tasks.push(tokio::spawn(async move {
                run_local_tcp_forward_with_listener_quiet(
                    listener,
                    connection,
                    session,
                    local_addr,
                    remote_host,
                    remote_port,
                )
                .await
            }));
        }

        if !dynamic_listeners.is_empty() {
            let (_, peer_rx) = watch::channel(Some(ForwardPeer::new(connected, 0, false)));
            for (listener, local_addr) in dynamic_listeners {
                tasks.push(tokio::spawn(run_resilient_socks_listener(
                    listener,
                    peer_rx.clone(),
                    local_addr,
                )));
            }
        }

        for (spec, forward, control) in udp_ready {
            let connection = connected.connection.clone();
            let remote_port = spec.remote_port;
            tasks.push(tokio::spawn(async move {
                let opened_at = Instant::now();
                let start_stats = forward.stats_snapshot();
                tracing::info!(message = %udp::format_open_line(&spec), "udp forwarding event");
                let result = forward
                    .run_with_control(connection, control, remote_port)
                    .await;
                let stats = forward.stats_snapshot().delta_since(start_stats);
                match &result {
                    Ok(()) => tracing::info!(
                        message = %udp::format_close_line(&spec, opened_at.elapsed(), stats),
                        "udp forwarding event"
                    ),
                    Err(err) => tracing::info!(
                        message = %format!(
                            "[udp -L {}] closed after {}, error={err}",
                            spec.local_addr(),
                            udp::format_duration(opened_at.elapsed())
                        ),
                        "udp forwarding event"
                    ),
                }
                result
            }));
        }

        for (listener, local, remote) in unix_connects {
            tasks.push(tokio::spawn(run_local_unix_forward_with_listener_quiet(
                listener,
                connected.connection.clone(),
                connected.session.clone(),
                local,
                remote,
            )));
        }

        if !reverse_forwards.is_empty() {
            tasks.push(tokio::spawn(run_unix_reverse_forwards_quiet(
                connected.connection.clone(),
                connected.session.clone(),
                reverse_forwards,
            )));
        }

        Ok(ForwardRuntime {
            tasks,
            listen_controls,
            peer_tx: None,
            generation: 0,
            wants_delta: false,
            cleanup_unix_paths: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ForwardStartOptions {
    cleanup_explicit_unix_sockets: bool,
}

const MAX_DELTA_STREAMS: usize = 64;

struct DeltaPeer {
    version: delta::Version,
    history: delta::History,
    streams: Semaphore,
}

#[derive(Clone)]
struct ForwardPeer {
    connection: Connection,
    session: PeerSession,
    generation: u64,
    delta: Option<Arc<DeltaPeer>>,
    udp_fanout: Arc<std::sync::OnceLock<portl_core::net::udp_client::UdpDatagramFanout>>,
}

impl ForwardPeer {
    fn new(connected: &ConnectedPeer, generation: u64, wants_delta: bool) -> Self {
        let delta = if !wants_delta {
            None
        } else if let Some(version) = delta_version(&connected.session) {
            tracing::info!(
                target: "portl_delta",
                event = "portl.delta.discovery",
                mode = "delta",
                reason = "advertised",
                version = version.number(),
            );
            Some(Arc::new(DeltaPeer {
                version,
                history: delta::History::default(),
                streams: Semaphore::new(MAX_DELTA_STREAMS),
            }))
        } else {
            tracing::info!(
                target: "portl_delta",
                event = "portl.delta.discovery",
                mode = "tcp",
                reason = delta_unavailable(&connected.session),
            );
            None
        };
        Self {
            connection: connected.connection.clone(),
            session: connected.session.clone(),
            generation,
            delta,
            udp_fanout: Arc::new(std::sync::OnceLock::new()),
        }
    }
}

fn delta_unavailable(session: &PeerSession) -> &'static str {
    if !session.effective_caps.meta.as_ref().is_some_and(|m| m.info) {
        "no_meta_info"
    } else if session.supported_alpns.is_empty() {
        "discovery_unavailable"
    } else {
        "not_advertised"
    }
}

struct DeltaTrace<'a> {
    connection: Option<&'a Connection>,
    started: Instant,
    phase: &'static str,
    mode: &'static str,
    version: Option<delta::Version>,
}

impl DeltaTrace<'_> {
    fn path(&self) -> &'static str {
        self.connection
            .and_then(|connection| {
                connection
                    .paths()
                    .iter()
                    .find(iroh::endpoint::Path::is_selected)
                    .map(|path| PathKind::from_flags(path.is_relay(), path.is_ip()))
            })
            .unwrap_or(PathKind::Unknown)
            .as_str()
    }

    fn duration_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn opened(&mut self, mode: &'static str, reason: &'static str) {
        self.phase = "bridge";
        self.mode = mode;
        tracing::info!(
            target: "portl_delta",
            event = "portl.delta.open",
            mode,
            reason,
            version = self.version.map(delta::Version::number),
            path = self.path(),
            duration_ms = self.duration_ms(),
        );
    }

    fn closed_tcp(&self, reason: &'static str, upstream_bytes: u64, downstream_bytes: u64) {
        tracing::info!(
            target: "portl_delta",
            event = "portl.delta.close",
            mode = "tcp",
            reason,
            version = self.version.map(delta::Version::number),
            path = self.path(),
            duration_ms = self.duration_ms(),
            upstream_bytes,
            downstream_bytes,
        );
    }

    fn failed(&self, error: &anyhow::Error) {
        // Do not format errors: a rejection can contain arbitrary peer text.
        let reason = match self.connection {
            None => "peer_unavailable",
            Some(connection) => match connection.close_reason() {
                Some(ConnectionError::LocallyClosed) => "shutdown",
                Some(_) => "quic_closed",
                None => delta_error_reason(error, self.phase),
            },
        };
        if matches!(reason, "peer_unavailable" | "shutdown") {
            tracing::debug!(
                target: "portl_delta",
                event = "portl.delta.failed",
                phase = self.phase,
                mode = self.mode,
                reason,
                version = self.version.map(delta::Version::number),
                path = self.path(),
                duration_ms = self.duration_ms(),
            );
        } else {
            tracing::warn!(
                target: "portl_delta",
                event = "portl.delta.failed",
                phase = self.phase,
                mode = self.mode,
                reason,
                version = self.version.map(delta::Version::number),
                path = self.path(),
                duration_ms = self.duration_ms(),
            );
        }
    }
}

// Native QUIC operations return typed errors; Tokio's copy wraps them in io::Error.
fn stream_error<T: std::error::Error + Send + Sync + 'static>(error: &anyhow::Error) -> Option<&T> {
    error.downcast_ref::<T>().or_else(|| {
        error
            .downcast_ref::<std::io::Error>()?
            .get_ref()?
            .downcast_ref::<T>()
    })
}

fn delta_error_reason(error: &anyhow::Error, phase: &str) -> &'static str {
    if error.is::<tokio::time::error::Elapsed>() {
        return "setup_timeout";
    }
    if error.is::<TcpRequestRejected>() {
        return "rejected";
    }
    if let Some(error) = error.downcast_ref::<delta::ReplyReadError>() {
        return match error {
            delta::ReplyReadError::Reset => "quic_reset",
            delta::ReplyReadError::Closed => "quic_closed",
        };
    }
    match (
        stream_error::<ReadError>(error),
        stream_error::<WriteError>(error),
    ) {
        (Some(ReadError::Reset(_)), _) | (_, Some(WriteError::Stopped(_))) => "quic_reset",
        (Some(_), _) | (_, Some(_)) => "quic_closed",
        _ if error.is::<ClosedStream>() || error.is::<ConnectionError>() => "quic_closed",
        _ if phase == "bridge" && error.is::<std::io::Error>() => "local_io",
        _ => "protocol",
    }
}

async fn wait_for_forward_peer(
    rx: &mut watch::Receiver<Option<ForwardPeer>>,
) -> Result<ForwardPeer> {
    loop {
        if let Some(peer) = rx.borrow_and_update().clone()
            && peer.connection.close_reason().is_none()
        {
            tracing::debug!(
                generation = peer.generation,
                "forward using peer generation"
            );
            return Ok(peer);
        }
        // The owning command sets the reconnect budget. A worker must not
        // disappear just because a separate, shorter hold timer expired.
        rx.changed().await.context("forward peer owner stopped")?;
    }
}

async fn run_resilient_tcp_forward_listener(
    listener: TcpListener,
    peer_rx: watch::Receiver<Option<ForwardPeer>>,
    local_addr: String,
    remote_host: String,
    remote_port: u16,
    use_delta: bool,
) -> Result<()> {
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let (local, client_addr) = tokio::select! {
            accepted = listener.accept() => accepted.context("accept local tcp connection")?,
            result = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(error)) = result {
                    if use_delta {
                        tracing::warn!(target: "portl_delta", event = "portl.delta.task_failed");
                    } else {
                        tracing::warn!(%error, "TCP client task failed");
                    }
                }
                continue;
            }
        };
        let local = PendingTcp::new(local);
        let peer_rx = peer_rx.clone();
        let local_addr = local_addr.clone();
        let remote_host = remote_host.clone();
        clients.spawn(async move {
            let started = Instant::now();
            if !use_delta {
                tracing::info!(
                    message = %format!(
                        "[tcp -L {local_addr}] opened client={client_addr} -> remote {remote_host}:{remote_port}"
                    ),
                    "tcp forwarding event"
                );
            }
            let result = forward_resilient_tcp_client(
                local,
                peer_rx,
                &remote_host,
                remote_port,
                use_delta,
            )
            .await;
            if use_delta {
                return;
            }
            match result {
                Ok(stats) => tracing::info!(
                    message = %portl_core::net::tcp_client::format_close_line(&local_addr, client_addr, started.elapsed(), stats),
                    "tcp forwarding event"
                ),
                Err(err) => tracing::info!(
                    message = %format!(
                        "[tcp -L {local_addr}] closed client={client_addr} after {}, error={}",
                        udp::format_duration(started.elapsed()),
                        portl_core::diagnostics::redact_text(&format!("{err:#}"))
                    ),
                    "tcp forwarding event"
                ),
            }
        });
    }
}

async fn forward_resilient_tcp_client(
    local: PendingTcp,
    peer_rx: watch::Receiver<Option<ForwardPeer>>,
    remote_host: &str,
    remote_port: u16,
    use_delta: bool,
) -> Result<TcpForwardStats> {
    let peer = peer_rx.borrow().clone();
    let mut trace = use_delta.then(|| DeltaTrace {
        connection: peer.as_ref().map(|peer| &peer.connection),
        started: Instant::now(),
        phase: "peer_wait",
        mode: "none",
        version: None,
    });
    let result = bridge_tcp(
        local,
        peer.as_ref(),
        remote_host,
        remote_port,
        trace.as_mut(),
    )
    .await;
    if let (Some(trace), Err(error)) = (trace, &result) {
        trace.failed(error);
    }
    result
}

fn tcp_setup_result<T>(local: PendingTcp, opened: Result<T>) -> Result<(PendingTcp, T)> {
    match opened {
        Ok(opened) => Ok((local, opened)),
        Err(error) if error.is::<TcpRequestRejected>() => {
            // An explicit rejection establishes that no tunnel was accepted.
            drop(local.into_inner());
            Err(error)
        }
        Err(error) => Err(error),
    }
}

async fn bridge_tcp(
    local: PendingTcp,
    peer: Option<&ForwardPeer>,
    remote_host: &str,
    remote_port: u16,
    mut trace: Option<&mut DeltaTrace<'_>>,
) -> Result<TcpForwardStats> {
    let Some(peer) = peer else {
        drop(local.into_inner());
        bail!("forward unavailable while peer reconnects");
    };
    if let Some(log) = trace.as_deref_mut() {
        log.phase = "open";
        log.mode = "tcp";
    }
    // Reserve before opening. Once dispatched, neither an error nor a plain
    // selection may cause a second destination dial or replay any client bytes.
    let (local, send, recv, reason) = if let Some(log) = trace.as_deref_mut()
        && let Some(state) = &peer.delta
        && let Ok(permit) = state.streams.try_acquire()
    {
        log.mode = "delta";
        let version = state.version;
        log.version = Some(version);
        let opened = network_lifecycle::stream_setup(
            "delta TCP forward setup",
            open_delta_tcp(
                &peer.connection,
                &peer.session,
                remote_host,
                remote_port,
                version,
            ),
        )
        .await;
        let (local, (send, recv, mode)) = tcp_setup_result(local, opened)?;
        if mode == DeltaMode::Compressed {
            log.opened("delta", "negotiated");
            let stats = delta::client(
                local.into_inner(),
                send,
                recv,
                state.history.clone(),
                remote_host,
                remote_port,
                version,
            )
            .await?;
            tracing::info!(
                target: "portl_delta",
                event = "portl.delta.close",
                mode = "delta",
                version = version.number(),
                path = log.path(),
                duration_ms = log.duration_ms(),
                upstream_bytes = stats.upstream_bytes,
                downstream_bytes = stats.downstream_bytes,
                framed_bytes = stats.framed_bytes,
                independent = stats.independent,
                deltas = stats.deltas,
                raw_bytes = stats.raw_bytes,
                download_framed_bytes = stats.download_framed_bytes,
                download_compressed_bytes = stats.download_compressed_bytes,
                download_records = stats.download_records,
                masked_seeds = stats.masked_seeds,
                masked_reused_bytes = stats.masked_reused_bytes,
            );
            return Ok(TcpForwardStats {
                upstream_bytes: stats.upstream_bytes,
                downstream_bytes: stats.downstream_bytes,
            });
        }
        drop(permit);
        (local, send, recv, "agent_capacity")
    } else {
        let opened = network_lifecycle::stream_setup(
            "TCP forward setup",
            open_tcp(&peer.connection, &peer.session, remote_host, remote_port),
        )
        .await;
        let (local, (send, recv)) = tcp_setup_result(local, opened)?;
        let reason = if peer.delta.is_some() {
            "capacity"
        } else {
            delta_unavailable(&peer.session)
        };
        (local, send, recv, reason)
    };
    if let Some(log) = trace.as_deref_mut() {
        log.opened("tcp", reason);
    }
    let (upstream_bytes, downstream_bytes) = forward_tcp(local.into_inner(), send, recv).await?;
    if let Some(log) = trace {
        log.closed_tcp(reason, upstream_bytes, downstream_bytes);
    }
    Ok(TcpForwardStats {
        upstream_bytes,
        downstream_bytes,
    })
}

async fn run_resilient_socks_listener(
    listener: TcpListener,
    peer_rx: watch::Receiver<Option<ForwardPeer>>,
    local_addr: String,
) -> Result<()> {
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let (local, client_addr) = tokio::select! {
            accepted = listener.accept() => accepted.context("accept local SOCKS5 connection")?,
            result = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!(%error, "SOCKS5 client task failed");
                }
                continue;
            }
        };
        let local = PendingTcp::new(local);
        let peer = peer_rx.borrow().clone();
        let local_addr = local_addr.clone();
        clients.spawn(async move {
            let started = Instant::now();
            let peer = peer.as_ref().map(|peer| (&peer.connection, &peer.session));
            match socks::forward_client(local, peer, network_lifecycle::STREAM_SETUP_TIMEOUT).await
            {
                Ok(stats) => tracing::info!(
                    message = %format!(
                        "[tcp -D {local_addr}] closed client={client_addr} after {}, up={} down={}",
                        udp::format_duration(started.elapsed()),
                        stats.upstream_bytes,
                        stats.downstream_bytes,
                    ),
                    "tcp forwarding event"
                ),
                Err(error) => tracing::info!(
                    message = %format!(
                        "[tcp -D {local_addr}] closed client={client_addr} after {}, error={}",
                        udp::format_duration(started.elapsed()),
                        portl_core::diagnostics::redact_text(&format!("{error:#}")),
                    ),
                    "tcp forwarding event"
                ),
            }
        });
    }
}

async fn run_resilient_unix_forward_listener(
    listener: LocalUnixForwardListener,
    peer_rx: watch::Receiver<Option<ForwardPeer>>,
    local_path: String,
    remote_path: String,
) -> Result<()> {
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let (local, _) = tokio::select! {
            accepted = listener.accept() => accepted.context("accept local unix connection")?,
            result = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!(%error, "Unix client task failed");
                }
                continue;
            }
        };
        let peer_rx = peer_rx.clone();
        let local_path = local_path.clone();
        let remote_path = remote_path.clone();
        clients.spawn(async move {
            let started = Instant::now();
            tracing::info!(
                message = %format!("[unix -L {local_path}] opened -> remote {remote_path}"),
                "unix forwarding event"
            );
            match forward_resilient_unix_client(local, peer_rx, &remote_path).await {
                Ok(stats) => tracing::info!(
                    message = %portl_core::net::unix_client::format_close_line("-L", &local_path, started.elapsed(), stats),
                    "unix forwarding event"
                ),
                Err(err) => tracing::info!(
                    message = %format!(
                        "[unix -L {local_path}] closed after {}, error={}",
                        udp::format_duration(started.elapsed()),
                        portl_core::diagnostics::redact_text(&format!("{err:#}"))
                    ),
                    "unix forwarding event"
                ),
            }
        });
    }
}

async fn forward_resilient_unix_client(
    local: UnixStream,
    peer_rx: watch::Receiver<Option<ForwardPeer>>,
    remote_path: &str,
) -> Result<portl_core::net::unix_client::UnixForwardStats> {
    let peer = peer_rx
        .borrow()
        .clone()
        .context("forward unavailable while peer reconnects")?;
    let (send, recv) = network_lifecycle::stream_setup(
        "Unix forward setup",
        open_unix(&peer.connection, &peer.session, remote_path),
    )
    .await?;
    let (upstream_bytes, downstream_bytes) = forward_stream(local, recv, send).await?;
    Ok(portl_core::net::unix_client::UnixForwardStats {
        upstream_bytes,
        downstream_bytes,
    })
}

async fn run_resilient_udp_forward(
    forward: LocalUdpForwardHandle,
    mut peer_rx: watch::Receiver<Option<ForwardPeer>>,
    spec: udp::LocalForwardSpec,
) -> Result<()> {
    let mut backoff = Backoff::default();
    loop {
        let peer = wait_for_forward_peer(&mut peer_rx).await?;
        let started = Instant::now();
        let operation = async {
            let control = network_lifecycle::setup(
                "UDP control setup",
                open_udp(
                    &peer.connection,
                    &peer.session,
                    forward.session_id(),
                    vec![UdpBind {
                        local_port_range: (spec.local_port, spec.local_port),
                        target_host: spec.remote_host.clone(),
                        target_port_range: (spec.remote_port, spec.remote_port),
                    }],
                ),
            )
            .await?;
            let start_stats = forward.stats_snapshot();
            tracing::info!(message = %udp::format_open_line(&spec), "udp forwarding event");
            let fanout = peer.udp_fanout.get_or_init(|| {
                portl_core::net::udp_client::UdpDatagramFanout::new(peer.connection.clone())
            });
            let result = forward
                .run_with_control_via_fanout(
                    peer.connection.clone(),
                    control,
                    spec.remote_port,
                    fanout,
                )
                .await;
            tracing::info!(message = %udp::format_close_line(&spec, started.elapsed(), forward.stats_snapshot().delta_since(start_stats)), "udp forwarding event");
            result
        };
        let result = tokio::select! {
            result = operation => result,
            _ = peer.connection.closed() => continue,
            changed = peer_rx.changed() => {
                changed.context("forward peer owner stopped")?;
                continue;
            }
        };
        if let Err(error) = result {
            if !network_lifecycle::retryable(&error) {
                return Err(error).context("UDP forward rejected");
            }
            tracing::warn!(error = %portl_core::diagnostics::redact_text(&format!("{error:#}")), local = %spec.local_addr(), "UDP control retry");
        }
        if started.elapsed() >= Duration::from_secs(30) {
            backoff.reset();
        }
        tokio::select! {
            () = tokio::time::sleep(backoff.next()) => {},
            _ = peer.connection.closed() => {},
            changed = peer_rx.changed() => { changed.context("forward peer owner stopped")?; }
        }
    }
}

async fn run_resilient_unix_reverse_forward(
    mut peer_rx: watch::Receiver<Option<ForwardPeer>>,
    forwards: Vec<(String, String, bool)>,
) -> Result<()> {
    loop {
        let peer = wait_for_forward_peer(&mut peer_rx).await?;
        let operation = async {
            let deadline = tokio::time::Instant::now() + network_lifecycle::SETUP_TIMEOUT;
            let mut controls = Vec::new();
            let mut routes = Vec::new();
            for (remote, local, cleanup) in &forwards {
                let control = network_lifecycle::before_deadline(
                    deadline,
                    "reverse Unix listener setup",
                    open_unix_listen(&peer.connection, &peer.session, remote, *cleanup),
                )
                .await?;
                controls.push(control);
                routes.push((remote.clone(), local.clone()));
            }
            let result = run_unix_reverse_forwards_quiet(
                peer.connection.clone(),
                peer.session.clone(),
                routes,
            )
            .await;
            for control in controls {
                let _ = control.close();
            }
            result
        };
        let result = tokio::select! {
            result = operation => result,
            _ = peer.connection.closed() => continue,
            changed = peer_rx.changed() => {
                changed.context("forward peer owner stopped")?;
                continue;
            }
        };
        if peer.connection.close_reason().is_some() {
            continue;
        }
        // A live peer may have applied a listen request before its reply was
        // lost. Do not blindly repeat that mutation on the same connection.
        result.context("reverse Unix forward stopped; setup was not replayed")?;
        bail!("reverse Unix forward ended while the peer was still connected");
    }
}

pub(crate) fn supervise_forwarding<'a, T: 'a>(
    runtime: &'a mut Option<ForwardRuntime>,
    operation: impl Future<Output = Result<T>> + 'a,
) -> impl Future<Output = Result<T>> + 'a {
    // Box before constructing the outer future so nested attach/reconnect
    // operations do not multiply its stack allocation.
    let operation = Box::pin(operation);
    async move {
        let Some(runtime) = runtime else {
            return operation.await;
        };
        tokio::select! {
            result = operation => result,
            error = runtime.failed() => Err(error.context(network_lifecycle::RetryClass::Permanent)),
        }
    }
}

pub(crate) struct ForwardRuntime {
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
    listen_controls: Vec<UnixListenControl>,
    peer_tx: Option<watch::Sender<Option<ForwardPeer>>>,
    wants_delta: bool,
    generation: u64,
    cleanup_unix_paths: Vec<PathBuf>,
}

impl ForwardRuntime {
    pub(crate) fn reconnect(&mut self, connected: &ConnectedPeer) {
        if let Some(peer_tx) = &self.peer_tx {
            if peer_tx
                .borrow()
                .as_ref()
                .is_some_and(|peer| peer.connection.stable_id() == connected.connection.stable_id())
            {
                return;
            }
            self.generation = self.generation.saturating_add(1);
            peer_tx.send_replace(Some(ForwardPeer::new(
                connected,
                self.generation,
                self.wants_delta,
            )));
        }
    }

    pub(crate) fn disconnected(&mut self) {
        if let Some(peer_tx) = &self.peer_tx {
            peer_tx.send_replace(None);
        }
    }

    pub(crate) async fn failed(&mut self) -> anyhow::Error {
        std::future::poll_fn(|cx| {
            for index in 0..self.tasks.len() {
                if let std::task::Poll::Ready(result) =
                    std::pin::Pin::new(&mut self.tasks[index]).poll(cx)
                {
                    drop(self.tasks.swap_remove(index));
                    let error = match result {
                        Ok(Ok(())) => anyhow::anyhow!("forward worker ended unexpectedly"),
                        Ok(Err(error)) => error.context("forward worker failed"),
                        Err(error) => anyhow::Error::new(error)
                            .context("forward worker panicked or was cancelled"),
                    };
                    return std::task::Poll::Ready(error);
                }
            }
            std::task::Poll::Pending
        })
        .await
    }

    pub(crate) async fn shutdown(&mut self) {
        self.abort();
        if tokio::time::timeout(Duration::from_secs(2), async {
            for task in self.tasks.drain(..) {
                let _ = task.await;
            }
        })
        .await
        .is_err()
        {
            tracing::warn!("forward worker shutdown deadline exceeded");
        }
    }

    pub(crate) fn abort(&mut self) {
        for control in self.listen_controls.drain(..) {
            let _ = control.close();
        }
        for task in &self.tasks {
            task.abort();
        }
        cleanup_unix_socket_paths(&self.cleanup_unix_paths);
    }
}

#[cfg(unix)]
fn cleanup_unix_socket_paths(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(not(unix))]
fn cleanup_unix_socket_paths(_paths: &[PathBuf]) {}

impl Drop for ForwardRuntime {
    fn drop(&mut self) {
        self.abort();
    }
}

fn sort_dedup_port_rules(rules: &mut Vec<PortRule>) {
    rules.sort_by(|a, b| {
        a.host_glob
            .cmp(&b.host_glob)
            .then(a.port_min.cmp(&b.port_min))
            .then(a.port_max.cmp(&b.port_max))
    });
    rules.dedup_by(|a, b| {
        a.host_glob == b.host_glob && a.port_min == b.port_min && a.port_max == b.port_max
    });
}

fn looks_like_unix_socket_spec(spec: &str) -> bool {
    spec.starts_with('/')
        || spec.starts_with(':')
        || spec
            .split_once(':')
            .is_some_and(|(left, right)| left.starts_with('/') || right.starts_with('/'))
}

pub(crate) fn source_label() -> Result<String> {
    socket::local_socket_source_label()
}

pub(crate) fn parse_for_target(peer: &str, args: &ForwardingArgs) -> Result<(String, ForwardPlan)> {
    let source_label = source_label().context("resolve local forwarding label")?;
    let plan = args.parse(peer, &source_label)?;
    Ok((source_label, plan))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::ForwardingArgs;
    use crate::commands::peer_resolve::ConnectedPeer;
    use portl_core::delta::{self, Version};
    use portl_core::net::PeerSession;
    use portl_core::net::tcp_bridge::PendingTcp;
    use portl_core::test_util::pair;
    use portl_core::ticket::schema::{Capabilities, ShellCaps};

    const TEST_ALPN: &[u8] = b"portl/forwarding-plan-start-test/v1";

    #[tokio::test(start_paused = true)]
    async fn disconnected_worker_waits_for_owner_and_observes_owner_shutdown() {
        let (tx, mut rx) = tokio::sync::watch::channel(None);
        let worker = tokio::spawn(async move { super::wait_for_forward_peer(&mut rx).await });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(121)).await;
        assert!(!worker.is_finished());
        drop(tx);
        assert!(worker.await.unwrap().is_err());
    }

    #[test]
    fn parses_mixed_local_and_remote_forwarding_flags() {
        let args = ForwardingArgs {
            local: vec![
                "8080:3000".to_owned(),
                "5353/udp".to_owned(),
                "/run/herdr.sock".to_owned(),
            ],
            remote: vec!["/tmp/local-agent.sock".to_owned()],
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();
        assert_eq!(plan.tcp.len(), 1);
        assert_eq!(plan.udp.len(), 1);
        assert_eq!(plan.unix.len(), 2);
    }

    fn advertise_delta(peer: &mut ConnectedPeer, version: Version) {
        // Older ALPN first: discovery prefers v3 regardless of advertised order.
        peer.session.supported_alpns =
            vec![String::from_utf8_lossy(Version::V2.alpn()).into_owned()];
        if version == Version::V3 {
            peer.session
                .supported_alpns
                .push(String::from_utf8_lossy(Version::V3.alpn()).into_owned());
        }
    }

    #[tokio::test]
    async fn delta_selection_is_per_listener_and_per_peer_without_replay() {
        use crate::commands::tcp::parse_local_spec;
        use tokio::io::AsyncReadExt;

        let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain.local_addr().unwrap();
        let port = unused_tcp_port().await;
        let delta_addr = format!("127.0.0.1:{port}");
        let forward_plan = super::ForwardPlan {
            tcp: vec![
                parse_local_spec(&format!("{port}:1234/delta")).unwrap(),
                parse_local_spec(&format!("{}:1234", plain_addr.port())).unwrap(),
            ],
            ..super::ForwardPlan::default()
        };
        drop(plain);
        let mut runtime = forward_plan.start_persistent().await.unwrap();
        let (mut old, server) = echo_test_peer().await;
        old.session.supported_alpns = vec!["portl/tcp-delta/v1".to_owned()];
        runtime.reconnect(&old);
        tcp_test_exchange(&delta_addr, b"unadvertised").await;
        finish_connected_test_peer(old, server).await;

        let (mut first, server) = echo_test_peer().await;
        advertise_delta(&mut first, Version::V3);
        runtime.reconnect(&first);
        tcp_test_exchange(&plain_addr.to_string(), b"not opted in").await;
        let state = runtime
            .peer_tx
            .as_ref()
            .unwrap()
            .borrow()
            .as_ref()
            .unwrap()
            .delta
            .clone()
            .unwrap();
        let _full = state
            .streams
            .try_acquire_many(u32::try_from(super::MAX_DELTA_STREAMS).unwrap())
            .unwrap();
        runtime.reconnect(&first);
        tcp_test_exchange(&delta_addr, b"at capacity").await;
        finish_connected_test_peer(first, server).await;

        // The previous generation is still at capacity. A fresh peer must use
        // delta, and even a negative ACK must not cause a second open.
        let (mut second, server) = connected_test_peer_with_handler(|connection| async move {
            let (mut send, recv) = connection.accept_bi().await.unwrap();
            let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
            let req = recv
                .read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(req.preamble.alpn.as_bytes(), Version::V3.alpn());
            let ack = portl_proto::tcp_v1::TcpAck {
                ok: false,
                error: Some("private rejection detail".to_owned()),
            };
            send.write_all(&postcard::to_stdvec(&ack).unwrap())
                .await
                .unwrap();
            send.finish().unwrap();
            assert!(connection.accept_bi().await.is_err(), "replayed TCP open");
        })
        .await;
        advertise_delta(&mut second, Version::V3);
        runtime.reconnect(&second);
        let mut client = tokio::net::TcpStream::connect(&delta_addr).await.unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        finish_connected_test_peer(second, server).await;
        runtime.shutdown().await;
    }

    async fn trace_forward<T>(forward: impl Future<Output = T>) -> (T, Vec<serde_json::Value>) {
        use std::io::{BufRead, BufReader, Seek};
        use tracing::instrument::WithSubscriber;

        let mut file = tempfile::tempfile().unwrap();
        let writer = file.try_clone().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_env_filter("portl_delta=debug")
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let result = forward.with_subscriber(subscriber).await;
        file.rewind().unwrap();
        let events = BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect();
        (result, events)
    }

    async fn local_tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        (client, local)
    }

    const BANNER: &[u8] = b"\x01ready\0";
    const UPLOAD: &[u8] = b"\x00unframed\xff";

    async fn delta_ack_peer(
        version: Version,
        mode: Option<u8>,
    ) -> (ConnectedPeer, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut connected, server) =
            connected_test_peer_with_handler(move |connection| async move {
                let (mut send, recv) = connection.accept_bi().await.unwrap();
                let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                let req = recv
                    .read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(req.preamble.alpn.as_bytes(), version.alpn());
                let mut bytes = postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                    ok: true,
                    error: None,
                })
                .unwrap();
                bytes.extend(mode);
                if mode == Some(0) {
                    bytes.extend_from_slice(BANNER);
                }
                send.write_all(&bytes).await.unwrap();
                if mode == Some(1) {
                    let (mut destination, tcp) = local_tcp_pair().await;
                    let echo = async {
                        destination.write_all(BANNER).await.unwrap();
                        let mut bytes = Vec::new();
                        destination.read_to_end(&mut bytes).await.unwrap();
                        assert_eq!(bytes, UPLOAD);
                        destination.write_all(&bytes).await.unwrap();
                        destination.shutdown().await.unwrap();
                    };
                    let bridge = delta::agent(
                        tcp,
                        send,
                        recv,
                        delta::History::default(),
                        &req.host,
                        req.port,
                        version,
                    );
                    let (result, ()) = tokio::join!(bridge, echo);
                    result.unwrap();
                } else {
                    if mode == Some(0) {
                        bytes.clear();
                        recv.read_to_end(&mut bytes).await.unwrap();
                        assert_eq!(bytes, UPLOAD);
                        send.write_all(&bytes).await.unwrap();
                    }
                    send.finish().unwrap();
                }
                assert!(connection.accept_bi().await.is_err(), "second TCP open");
            })
            .await;
        advertise_delta(&mut connected, version);
        (connected, server)
    }

    const PRIVATE_HOST: &str = "private.test";

    fn delta_event_fields<'a>(
        events: &'a [serde_json::Value],
        name: &str,
    ) -> &'a serde_json::Value {
        events
            .iter()
            .map(|event| &event["fields"])
            .find(|fields| fields["event"] == name)
            .unwrap()
    }

    fn assert_delta_trace_scrubbed(events: &[serde_json::Value]) {
        let logs = serde_json::to_string(events).unwrap();
        for private in [PRIVATE_HOST, "unframed", "ready"] {
            assert!(!logs.contains(private));
        }
    }

    #[tokio::test]
    async fn delta_v2_and_v3_handshakes_bridge_and_report_versioned_counts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for version in [Version::V2, Version::V3] {
            let (connected, server) = delta_ack_peer(version, Some(1)).await;
            let (mut client, local) = local_tcp_pair().await;
            let forward = async {
                let peer = super::ForwardPeer::new(&connected, 0, true);
                let (_tx, rx) = tokio::sync::watch::channel(Some(peer));
                super::forward_resilient_tcp_client(
                    PendingTcp::new(local),
                    rx,
                    PRIVATE_HOST,
                    1234,
                    true,
                )
                .await
            };
            let exchange = async {
                let mut banner = [0; BANNER.len()];
                client.read_exact(&mut banner).await.unwrap();
                assert_eq!(banner, BANNER);
                client.write_all(UPLOAD).await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, UPLOAD);
            };
            let ((result, events), ()) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(trace_forward(forward), exchange)
                })
                .await
                .unwrap();
            let stats = result.unwrap();
            assert_eq!(stats.upstream_bytes, UPLOAD.len() as u64);
            assert_eq!(stats.downstream_bytes, (BANNER.len() + UPLOAD.len()) as u64);
            for name in [
                "portl.delta.discovery",
                "portl.delta.open",
                "portl.delta.close",
            ] {
                let fields = delta_event_fields(&events, name);
                assert_eq!(fields["mode"], "delta");
                assert_eq!(fields["version"], version.number());
            }
            let fields = delta_event_fields(&events, "portl.delta.close");
            assert_eq!(fields["upstream_bytes"], stats.upstream_bytes);
            assert_eq!(fields["downstream_bytes"], stats.downstream_bytes);
            assert_eq!(fields["raw_bytes"], stats.upstream_bytes);
            assert!(fields["framed_bytes"].as_u64().unwrap() > stats.upstream_bytes);
            assert_eq!(fields["download_compressed_bytes"], 0);
            assert_eq!(fields["masked_seeds"], 0);
            assert_eq!(fields["masked_reused_bytes"], 0);
            let records = fields["download_records"].as_u64().unwrap();
            let framed = fields["download_framed_bytes"].as_u64().unwrap();
            match version {
                Version::V2 => {
                    assert_eq!(records, 0);
                    assert_eq!(framed, stats.downstream_bytes);
                }
                Version::V3 => {
                    assert!(records >= 2);
                    assert_eq!(framed, stats.downstream_bytes + 2 * records + 2);
                }
            }
            assert_delta_trace_scrubbed(&events);
            finish_connected_test_peer(connected, server).await;
        }
    }

    #[tokio::test]
    async fn agent_plain_selection_keeps_banner_and_releases_permit_without_reopening() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (connected, server) = delta_ack_peer(Version::V3, Some(0)).await;
        let peer = super::ForwardPeer::new(&connected, 0, true);
        let state = peer.delta.clone().unwrap();
        let _pooled = state.streams.try_acquire_many(40).unwrap();
        let available = state.streams.available_permits();
        let (_tx, rx) = tokio::sync::watch::channel(Some(peer));
        let (mut client, local) = local_tcp_pair().await;
        let forward = super::forward_resilient_tcp_client(
            PendingTcp::new(local),
            rx,
            PRIVATE_HOST,
            1234,
            true,
        );
        let exchange = async {
            let mut banner = [0; BANNER.len()];
            client.read_exact(&mut banner).await.unwrap();
            assert_eq!(banner, BANNER);
            assert_eq!(state.streams.available_permits(), available);
            client.write_all(UPLOAD).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, UPLOAD);
        };
        let ((result, events), ()) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(trace_forward(forward), exchange)
            })
            .await
            .unwrap();
        let byte_counts = result.unwrap();
        assert_eq!(byte_counts.upstream_bytes, UPLOAD.len() as u64);
        assert_eq!(
            byte_counts.downstream_bytes,
            (BANNER.len() + UPLOAD.len()) as u64
        );
        for name in ["portl.delta.open", "portl.delta.close"] {
            let fields = delta_event_fields(&events, name);
            assert_eq!(fields["mode"], "tcp");
            assert_eq!(fields["version"], Version::V3.number());
            assert_eq!(fields["reason"], "agent_capacity");
            assert!(matches!(
                fields["path"].as_str(),
                Some("direct_udp" | "relay" | "unknown")
            ));
            assert!(fields["duration_ms"].is_number());
        }
        assert_delta_trace_scrubbed(&events);
        finish_connected_test_peer(connected, server).await;
    }

    #[tokio::test]
    async fn missing_or_invalid_delta_mode_fails_before_forwarding_without_retry() {
        for mode in [None, Some(2)] {
            let (connected, server) = delta_ack_peer(Version::V3, mode).await;
            let peer = super::ForwardPeer::new(&connected, 0, true);
            let (_tx, rx) = tokio::sync::watch::channel(Some(peer));
            let (_client, local) = local_tcp_pair().await;
            let forward = super::forward_resilient_tcp_client(
                PendingTcp::new(local),
                rx,
                PRIVATE_HOST,
                1234,
                true,
            );
            let (result, events) =
                tokio::time::timeout(std::time::Duration::from_secs(5), trace_forward(forward))
                    .await
                    .unwrap();
            assert!(result.is_err());
            let fields = &events.last().unwrap()["fields"];
            assert_eq!(fields["event"], "portl.delta.failed");
            assert_eq!(fields["phase"], "open");
            assert_eq!(fields["mode"], "delta");
            assert_eq!(fields["version"], Version::V3.number());
            assert_eq!(fields["reason"], "protocol");
            assert!(fields["path"].is_string());
            assert!(fields["duration_ms"].is_number());
            assert_delta_trace_scrubbed(&events);
            finish_connected_test_peer(connected, server).await;
        }
    }

    #[tokio::test]
    async fn v3_reply_reset_and_missing_end_have_distinct_redacted_bridge_reasons() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const RESET_CODE: u32 = u32::MAX;
        for (reset, reason) in [(Some(RESET_CODE), "quic_reset"), (None, "protocol")] {
            let (mut connected, server) =
                connected_test_peer_with_handler(move |connection| async move {
                    let (mut send, recv) = connection.accept_bi().await.unwrap();
                    let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                    let req = recv
                        .read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(req.preamble.alpn.as_bytes(), Version::V3.alpn());
                    let mut ack = postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                        ok: true,
                        error: None,
                    })
                    .unwrap();
                    ack.push(1); // Compressed mode.
                    send.write_all(&ack).await.unwrap();
                    // Wait for the upload FIN to ensure the client has negotiated the bridge.
                    recv.read_to_end(&mut Vec::new()).await.unwrap();
                    if let Some(code) = reset {
                        send.reset(code.into()).unwrap();
                    } else {
                        send.finish().unwrap(); // Clean FIN without a reply END record.
                    }
                    connection.closed().await;
                })
                .await;
            advertise_delta(&mut connected, Version::V3);
            let peer = super::ForwardPeer::new(&connected, 0, true);
            let (_tx, rx) = tokio::sync::watch::channel(Some(peer));
            let (mut client, local) = local_tcp_pair().await;
            client.shutdown().await.unwrap();

            let forward = super::forward_resilient_tcp_client(
                PendingTcp::new(local),
                rx,
                PRIVATE_HOST,
                1234,
                true,
            );
            let (result, events) =
                tokio::time::timeout(std::time::Duration::from_secs(5), trace_forward(forward))
                    .await
                    .unwrap();
            assert!(result.is_err());
            let fields = delta_event_fields(&events, "portl.delta.failed");
            assert_eq!(fields["phase"], "bridge");
            assert_eq!(fields["mode"], "delta");
            assert_eq!(fields["version"], Version::V3.number());
            assert_eq!(fields["reason"], reason);
            assert!(fields.get("error").is_none());
            assert!(!fields.to_string().contains(&RESET_CODE.to_string()));
            assert_delta_trace_scrubbed(&events);
            finish_connected_test_peer(connected, server).await;
        }
    }

    #[tokio::test]
    async fn tcp_reply_reset_after_prefix_aborts_without_reopening() {
        reply_reset_after_prefix_aborts(false).await;
    }

    #[tokio::test]
    async fn agent_plain_reply_reset_after_prefix_aborts_without_reopening() {
        reply_reset_after_prefix_aborts(true).await;
    }

    // Unlike delta mode, a plain byte stream has no end record. A reply reset must
    // reach the local client as a reset, not as a complete close-delimited reply,
    // and an unfinished upload must reach the agent as a reset, not as FIN.
    async fn reply_reset_after_prefix_aborts(use_delta: bool) {
        use std::io::ErrorKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for request_fin in [false, true] {
            let (consumed_tx, consumed_rx) = tokio::sync::oneshot::channel();
            let (upload_tx, upload_rx) = tokio::sync::oneshot::channel();
            let (mut connected, server) =
                connected_test_peer_with_handler(move |connection| async move {
                    let (mut send, recv) = connection.accept_bi().await.unwrap();
                    let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                    let req = recv
                        .read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        Version::from_alpn(req.preamble.alpn.as_bytes()),
                        use_delta.then_some(Version::V3)
                    );
                    let mut reply = postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                        ok: true,
                        error: None,
                    })
                    .unwrap();
                    if use_delta {
                        reply.push(0); // Plain mode, as when the agent is at capacity.
                    }
                    reply.extend_from_slice(BANNER);
                    send.write_all(&reply).await.unwrap();
                    let mut upload = [0; UPLOAD.len()];
                    recv.read_exact(&mut upload).await.unwrap();
                    assert_eq!(upload, UPLOAD);
                    // Fault only after the client has consumed the reply prefix.
                    consumed_rx.await.unwrap();
                    if !request_fin {
                        send.reset(1u32.into()).unwrap();
                    }
                    let upload_end = recv.read(&mut [0]).await.map_err(|error| error.kind());
                    if request_fin {
                        // Wait until the upload FIN is visible before injecting the fault.
                        send.reset(1u32.into()).unwrap();
                    }
                    upload_tx.send(upload_end).unwrap();
                    assert!(connection.accept_bi().await.is_err(), "second TCP open");
                })
                .await;
            if use_delta {
                advertise_delta(&mut connected, Version::V3);
            }
            let peer = super::ForwardPeer::new(&connected, 0, use_delta);
            let (_tx, rx) = tokio::sync::watch::channel(Some(peer));
            let (mut client, local) = local_tcp_pair().await;
            let forward = super::forward_resilient_tcp_client(
                PendingTcp::new(local),
                rx,
                PRIVATE_HOST,
                1234,
                use_delta,
            );
            let exchange = async {
                client.write_all(UPLOAD).await.unwrap();
                if request_fin {
                    client.shutdown().await.unwrap();
                }
                let mut prefix = [0; BANNER.len()];
                client.read_exact(&mut prefix).await.unwrap();
                assert_eq!(prefix, BANNER);
                consumed_tx.send(()).unwrap();
                client.read(&mut [0]).await.map_err(|error| error.kind())
            };
            let (result, local_end) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(forward, exchange)
                })
                .await
                .unwrap();
            assert!(result.is_err());
            let upload_end = tokio::time::timeout(std::time::Duration::from_secs(5), upload_rx)
                .await
                .unwrap()
                .unwrap();
            // A request direction the client already finished keeps its FIN.
            let reset: Result<usize, _> = Err(ErrorKind::ConnectionReset);
            let expected_upload = if request_fin { Ok(0) } else { reset };
            assert_eq!(
                (local_end, upload_end),
                (reset, expected_upload),
                "request_fin={request_fin}"
            );
            finish_connected_test_peer(connected, server).await;
        }
    }

    #[tokio::test]
    async fn offline_delta_client_is_not_a_protocol_warning() {
        let (_tx, rx) = tokio::sync::watch::channel(None);
        let (_client, local) = local_tcp_pair().await;
        let forward = super::forward_resilient_tcp_client(
            PendingTcp::new(local),
            rx,
            "private.test",
            1234,
            true,
        );
        let (result, events) = trace_forward(forward).await;
        assert!(result.is_err());
        let event = events.last().unwrap();
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["phase"], "peer_wait");
        assert_eq!(event["fields"]["mode"], "none");
        assert_eq!(event["fields"]["path"], "unknown");
        assert_eq!(event["fields"]["reason"], "peer_unavailable");
    }

    #[test]
    fn bridge_error_reasons_preserve_typed_quic_errors_through_context() {
        for (error, reason) in [
            (delta::ReplyReadError::Reset, "quic_reset"),
            (delta::ReplyReadError::Closed, "quic_closed"),
        ] {
            let error = anyhow::Error::new(error)
                .context("read reply")
                .context("forward TCP connection");
            assert_eq!(super::delta_error_reason(&error, "bridge"), reason);
        }
        let reset = std::io::Error::from(iroh::endpoint::ReadError::Reset(1u32.into()));
        let error = anyhow::Error::new(reset).context("copy remote to local");
        assert_eq!(super::delta_error_reason(&error, "bridge"), "quic_reset");
        let error = std::io::Error::from(std::io::ErrorKind::ConnectionReset).into();
        assert_eq!(super::delta_error_reason(&error, "bridge"), "local_io");
    }

    #[test]
    fn delta_is_not_a_generic_session_forward_or_a_unix_path_suffix() {
        let mut args = ForwardingArgs {
            local: vec!["127.0.0.1:18317:127.0.0.1:8317/delta".to_owned()],
            remote: Vec::new(),
        };
        let err = args.parse("remote-dev", "local-dev").unwrap_err();
        assert!(err.to_string().contains("portl tcp -L"));
        args.local = vec!["/tmp/delta".to_owned()];
        assert_eq!(args.parse("remote-dev", "local-dev").unwrap().unix.len(), 1);
    }

    #[test]
    fn rejects_remote_port_forwarding_until_protocol_exists() {
        let args = ForwardingArgs {
            local: Vec::new(),
            remote: vec!["9000:localhost:9000".to_owned()],
        };
        let err = args
            .parse("remote-dev", "local-dev")
            .expect_err("remote TCP -R should fail");
        assert!(
            err.to_string()
                .contains("TCP/UDP -R forwarding is not supported yet")
        );
    }

    #[test]
    fn renders_mixed_forwarding_summary_once() {
        let args = ForwardingArgs {
            local: vec!["8080:3000".to_owned(), "/run/herdr.sock".to_owned()],
            remote: Vec::new(),
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();
        let summary = plan.render_summary("remote-dev", "local-dev");
        assert_eq!(summary.matches("Forwarding through remote-dev").count(), 1);
        assert!(summary.contains("TCP ports:"));
        assert!(summary.contains("Unix sockets:"));
    }

    #[tokio::test]
    async fn forwarding_plan_start_fails_before_session_when_tcp_port_is_occupied() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = occupied.local_addr().unwrap();
        let (connected, accept_task) = connected_test_peer().await;
        let args = ForwardingArgs {
            local: vec![format!(
                "{}:{}",
                local_addr.port(),
                local_addr.port().saturating_add(1)
            )],
            remote: Vec::new(),
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();

        let Err(err) = plan.start(&connected).await else {
            panic!("occupied local TCP port should fail before attach/shell starts");
        };
        assert!(err.to_string().contains("bind local listener"), "{err}");
        finish_connected_test_peer(connected, accept_task).await;
    }

    #[tokio::test]
    async fn forwarding_plan_start_does_not_leave_partial_tcp_listener_when_later_bind_fails() {
        let first_port = unused_tcp_port().await;
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let (connected, accept_task) = connected_test_peer().await;
        let args = ForwardingArgs {
            local: vec![
                format!("{}:{}", first_port, first_port.saturating_add(1)),
                format!("{}:{}", occupied_port, occupied_port.saturating_add(1)),
            ],
            remote: Vec::new(),
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();

        for resilient in [false, true] {
            let result = if resilient {
                plan.start_for_attach(&connected).await
            } else {
                plan.start(&connected).await
            };
            let Err(err) = result else {
                panic!("occupied second TCP port should fail plan startup");
            };
            assert!(err.to_string().contains("bind local listener"), "{err}");
            let _rebound = tokio::net::TcpListener::bind(format!("127.0.0.1:{first_port}"))
                .await
                .expect("failed startup must release the first listener immediately");
        }
        finish_connected_test_peer(connected, accept_task).await;
    }

    #[tokio::test]
    async fn attach_forwarding_reaps_stale_explicit_local_unix_socket() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cua-driver.sock");
        let stale_listener = UnixListener::bind(&path).unwrap();
        drop(stale_listener);

        let (connected, accept_task) = connected_test_peer().await;
        let args = ForwardingArgs {
            local: vec![format!("{}:/remote/cua-driver.sock", path.display())],
            remote: Vec::new(),
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();

        let Err(err) = plan.start(&connected).await else {
            panic!("default forwarding should refuse stale explicit sockets");
        };
        assert!(
            err.to_string().contains("bind local unix listener"),
            "{err}"
        );

        let runtime = plan.start_for_attach(&connected).await.unwrap();
        assert!(path.exists(), "attach runtime should own the socket path");
        drop(runtime);
        wait_for_socket_removal(&path).await;
        finish_connected_test_peer(connected, accept_task).await;
    }

    async fn unused_tcp_port() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    async fn wait_for_socket_removal(path: &std::path::Path) {
        for _ in 0..20 {
            if !path.exists() {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert!(!path.exists(), "socket path was not removed: {path:?}");
    }

    #[tokio::test]
    async fn socks_success_waits_for_agent_ack_and_preserves_remote_domain() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (requested_tx, requested_rx) = tokio::sync::oneshot::channel();
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        let (connected, server) = connected_test_peer_with_handler(move |connection| async move {
            let (mut send, recv) = connection.accept_bi().await.unwrap();
            let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
            let request = recv
                .read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                .await
                .unwrap()
                .unwrap();
            requested_tx.send((request.host, request.port)).unwrap();
            ack_rx.await.unwrap();
            send.write_all(
                &postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                    ok: true,
                    error: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();
            send.write_all(b"ready").await.unwrap();
            let mut bytes = Vec::new();
            recv.read_to_end(&mut bytes).await.unwrap();
            send.write_all(&bytes).await.unwrap();
            send.finish().unwrap();
            connection.closed().await;
        })
        .await;
        let port = unused_tcp_port().await;
        let address = format!("127.0.0.1:{port}");
        let plan = super::ForwardPlan {
            dynamic: vec![crate::commands::socks::parse_dynamic_spec(&port.to_string()).unwrap()],
            ..super::ForwardPlan::default()
        };
        let mut runtime = plan.start_persistent().await.unwrap();
        runtime.reconnect(&connected);
        let mut client = socks_test_client(&address).await;
        let requested = tokio::time::timeout(std::time::Duration::from_secs(5), requested_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(requested, ("rancher.tcbs.com.vn".to_owned(), 443));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), client.read(&mut [0]))
                .await
                .is_err()
        );
        ack_tx.send(()).unwrap();
        let mut reply = [0; 10];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut ready = [0; 5];
        client.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response, b"request");
        runtime.shutdown().await;
        finish_connected_test_peer(connected, server).await;
    }

    #[tokio::test]
    async fn socks_agent_rejections_return_failure_without_success() {
        use tokio::io::AsyncReadExt;

        for (error, reply_code) in [
            ("Connection refused (os error 111)", 5),
            ("No route to host (os error 113)", 4),
            ("destination not permitted by ticket", 1),
        ] {
            let (connected, server) =
                connected_test_peer_with_handler(move |connection| async move {
                    let (mut send, recv) = connection.accept_bi().await.unwrap();
                    let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                    recv.read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                        .await
                        .unwrap()
                        .unwrap();
                    send.write_all(
                        &postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                            ok: false,
                            error: Some(error.to_owned()),
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                    send.finish().unwrap();
                    connection.closed().await;
                })
                .await;
            let port = unused_tcp_port().await;
            let address = format!("127.0.0.1:{port}");
            let plan = super::ForwardPlan {
                dynamic: vec![
                    crate::commands::socks::parse_dynamic_spec(&port.to_string()).unwrap(),
                ],
                ..super::ForwardPlan::default()
            };
            let mut runtime = plan.start(&connected).await.unwrap();
            let mut client = socks_test_client(&address).await;
            let mut reply = [0; 10];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.read_exact(&mut reply),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(reply, [5, reply_code, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            runtime.shutdown().await;
            finish_connected_test_peer(connected, server).await;
        }
    }

    #[tokio::test]
    async fn socks_stalled_tunnel_replies_network_unreachable_at_stream_deadline() {
        use tokio::io::AsyncReadExt;

        // A live peer connection whose stream never answers, as during a local
        // Wi-Fi outage: QUIC keeps the connection open but nothing gets through.
        let (requested_tx, requested_rx) = tokio::sync::oneshot::channel();
        let (connected, server) = connected_test_peer_with_handler(move |connection| async move {
            let (_send, recv) = connection.accept_bi().await.unwrap();
            let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
            recv.read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                .await
                .unwrap()
                .unwrap();
            requested_tx.send(()).unwrap();
            connection.closed().await;
        })
        .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let setup_timeout = std::time::Duration::from_millis(300);
        let forward = async {
            let (local, _) = listener.accept().await.unwrap();
            let started = tokio::time::Instant::now();
            let result = crate::commands::socks::forward_client(
                PendingTcp::new(local),
                Some((&connected.connection, &connected.session)),
                setup_timeout,
            )
            .await;
            (result, started.elapsed())
        };
        let client = async {
            let mut client = socks_test_client(&address).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            reply
        };
        let ((result, elapsed), reply) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            futures_util::future::join(forward, client),
        )
        .await
        .expect("stalled tunnel must not hold the SOCKS client");
        requested_rx.await.unwrap();
        assert_eq!(reply, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(elapsed >= setup_timeout);
        assert!(format!("{:#}", result.unwrap_err()).contains("deadline exceeded"));
        finish_connected_test_peer(connected, server).await;
    }

    #[tokio::test]
    async fn persistent_socks_listener_fails_fast_offline_and_keeps_port_across_generations() {
        use tokio::io::AsyncReadExt;

        let port = unused_tcp_port().await;
        let address = format!("127.0.0.1:{port}");
        let plan = super::ForwardPlan {
            dynamic: vec![crate::commands::socks::parse_dynamic_spec(&port.to_string()).unwrap()],
            ..super::ForwardPlan::default()
        };
        assert!(!plan.is_empty());
        assert!(plan.render_summary("vn3", "local").contains("-D"));
        let mut runtime = plan.start_persistent().await.unwrap();
        for generation in 0..2 {
            // Offline clients get a SOCKS5 "network unreachable" reply at once.
            let mut offline = socks_test_client(&address).await;
            let mut reply = [0; 10];
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                offline.read_exact(&mut reply),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(reply, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert!(tokio::net::TcpListener::bind(&address).await.is_err());
            let (connected, server) = echo_test_peer().await;
            runtime.reconnect(&connected);
            let payload = format!("generation {generation}");
            socks_test_exchange(&address, payload.as_bytes()).await;
            runtime.disconnected();
            finish_connected_test_peer(connected, server).await;
        }
        runtime.shutdown().await;
        let _released = tokio::net::TcpListener::bind(&address).await.unwrap();
    }

    async fn socks_test_client(address: &str) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client
                .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x13rancher.tcbs.com.vn\x01\xbb")
                .await
                .unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            client
        })
        .await
        .unwrap()
    }

    async fn socks_test_exchange(address: &str, payload: &[u8]) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = socks_test_client(address).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistent_listener_starts_offline_and_recovers_on_the_same_port() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let port = unused_tcp_port().await;
        let address = format!("127.0.0.1:{port}");
        let plan = super::ForwardPlan {
            tcp: vec![crate::commands::tcp::parse_local_spec(&format!("{port}:1234")).unwrap()],
            ..super::ForwardPlan::default()
        };
        let mut runtime = plan.start_persistent().await.unwrap();
        let mut offline = tokio::net::TcpStream::connect(&address).await.unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), offline.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(tokio::net::TcpListener::bind(&address).await.is_err());
        drop(offline);

        let (first, first_server) = echo_test_peer().await;
        let (second, second_server) = echo_test_peer().await;
        // Production keeps its endpoint alive across peer generations. Keep
        // these fixture endpoints alive too, so they can send QUIC close frames.
        let first_endpoint = first.endpoint.clone();
        let second_endpoint = second.endpoint.clone();
        let first_connection = first.connection.clone();
        let second_id = second.connection.stable_id();
        let mut state = runtime.peer_tx.as_ref().unwrap().subscribe();
        let mut attempts = std::collections::VecDeque::from([
            Err(anyhow::anyhow!("temporary transport failure")),
            Ok(first),
            Ok(second),
        ]);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let endpoint = first_endpoint.clone();
        let owner = tokio::spawn(async move {
            let mut shutdown = Box::pin(async { stopped.await.map_err(anyhow::Error::from) });
            let mut changes = crate::commands::network_lifecycle::NetworkChanges::new(
                futures_util::stream::pending(),
            );
            let result = crate::commands::persistent_forward::supervise(
                &mut runtime,
                &mut shutdown,
                &endpoint,
                &mut changes,
                || {
                    std::future::ready(
                        attempts
                            .pop_front()
                            .expect("unexpected extra connection attempt"),
                    )
                },
            )
            .await;
            runtime.shutdown().await;
            assert!(attempts.is_empty());
            result
        });
        tokio::time::timeout(
            Duration::from_secs(5),
            super::wait_for_forward_peer(&mut state),
        )
        .await
        .unwrap()
        .unwrap();
        tcp_test_exchange(&address, b"before reconnect").await;
        first_connection.close(1u32.into(), b"test terminal peer failure");
        let recovered = tokio::time::timeout(
            Duration::from_secs(5),
            super::wait_for_forward_peer(&mut state),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(recovered.connection.stable_id(), second_id);
        tcp_test_exchange(&address, b"after reconnect").await;
        stop.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), owner)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            std::process::ExitCode::SUCCESS
        );
        tokio::time::timeout(Duration::from_secs(5), first_server)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), second_server)
            .await
            .unwrap()
            .unwrap();
        first_endpoint.close().await;
        second_endpoint.close().await;
        let _rebound = tokio::net::TcpListener::bind(&address).await.unwrap();
    }

    async fn tcp_test_exchange(address: &str, payload: &[u8]) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
        })
        .await
        .unwrap();
    }

    async fn echo_test_peer() -> (ConnectedPeer, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncReadExt;
        connected_test_peer_with_handler(|connection| async move {
            while let Ok((mut send, recv)) = connection.accept_bi().await {
                let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                recv.read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                    .await
                    .unwrap()
                    .unwrap();
                send.write_all(
                    &postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                        ok: true,
                        error: None,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
                let mut bytes = Vec::new();
                recv.read_to_end(&mut bytes).await.unwrap();
                send.write_all(&bytes).await.unwrap();
                send.finish().unwrap();
            }
        })
        .await
    }

    #[tokio::test]
    async fn dropping_peer_owner_closes_connection_even_when_workers_hold_clones() {
        let (connected, server) = connected_test_peer_with_handler(|connection| async move {
            connection.closed().await;
        })
        .await;
        let endpoint = connected.endpoint.clone();
        let worker_connection = connected.connection.clone();
        drop(connected);
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(worker_connection.close_reason().is_some());
        endpoint.close().await;
    }

    #[tokio::test]
    async fn worker_failure_is_observed_and_shutdown_can_reap_remaining_tasks() {
        let mut runtime = super::ForwardPlan::default()
            .start_persistent()
            .await
            .unwrap();
        runtime
            .tasks
            .push(tokio::spawn(async { anyhow::bail!("listener failed") }));
        let error = runtime.failed().await;
        assert!(format!("{error:#}").contains("listener failed"));
        runtime.shutdown().await;
        assert!(runtime.tasks.is_empty());
    }

    async fn connected_test_peer() -> (ConnectedPeer, tokio::task::JoinHandle<()>) {
        connected_test_peer_with_handler(|connection| async move {
            connection.close(0u32.into(), b"done");
        })
        .await
    }

    async fn connected_test_peer_with_handler<F, Fut>(
        handler: F,
    ) -> (ConnectedPeer, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(iroh::endpoint::Connection) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (client, server) = pair().await.expect("endpoint pair");
        server.inner().set_alpns(vec![TEST_ALPN.to_vec()]);
        let accept_task = tokio::spawn({
            let server = server.clone();
            async move {
                let incoming = server.inner().accept().await.expect("incoming connection");
                let conn = incoming.await.expect("handshake");
                handler(conn).await;
            }
        });
        let connection = client
            .inner()
            .connect(server.addr(), TEST_ALPN)
            .await
            .expect("connect test endpoints");
        let connected = ConnectedPeer {
            endpoint: client.inner().clone(),
            connection,
            session: PeerSession {
                peer_token: [0; 16],
                effective_caps: Capabilities {
                    presence: 0,
                    shell: None,
                    tcp: None,
                    udp: None,
                    fs: None,
                    vpn: None,
                    meta: None,
                    unix: None,
                },
                server_time: 0,
                client_nonce_hash: [0; 16],
                supported_alpns: Vec::new(),
            },
            transport_observer: None,
        };
        (connected, accept_task)
    }

    #[tokio::test]
    async fn tcp_stream_reset_never_reopens_delivered_prefix() {
        reset_does_not_reopen(false).await;
    }

    #[tokio::test]
    async fn unix_stream_reset_never_reopens_delivered_prefix() {
        reset_does_not_reopen(true).await;
    }

    async fn reset_does_not_reopen(unix: bool) {
        use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

        let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
        let (connected, accept_task) =
            connected_test_peer_with_handler(move |connection| async move {
                let (mut send, recv) = connection.accept_bi().await.unwrap();
                let mut recv = portl_core::io::BufferedRecv::new(recv, Vec::new());
                if unix {
                    recv.read_frame::<portl_proto::unix_v1::UnixReq>(4096)
                        .await
                        .unwrap()
                        .unwrap();
                } else {
                    recv.read_frame::<portl_proto::tcp_v1::TcpReq>(4096)
                        .await
                        .unwrap()
                        .unwrap();
                }
                // Both protocol versions encode this acknowledgement as (ok, error).
                send.write_all(
                    &postcard::to_stdvec(&portl_proto::tcp_v1::TcpAck {
                        ok: true,
                        error: None,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
                let mut prefix = [0; 6];
                recv.read_exact(&mut prefix).await.unwrap();
                assert_eq!(&prefix, b"prefix");
                send.reset(1u32.into()).unwrap();
                reset_tx.send(()).unwrap();
                assert!(
                    connection.accept_bi().await.is_err(),
                    "an established client reopened its destination"
                );
            })
            .await;
        let (peer_tx, peer_rx) =
            tokio::sync::watch::channel(Some(super::ForwardPeer::new(&connected, 0, false)));
        let (mut client, bridge): (
            Box<dyn AsyncWrite + Unpin + Send>,
            tokio::task::JoinHandle<anyhow::Result<()>>,
        ) = if unix {
            let (client, local) = tokio::net::UnixStream::pair().unwrap();
            (
                Box::new(client),
                tokio::spawn(async move {
                    super::forward_resilient_unix_client(local, peer_rx, "/tmp/test.sock")
                        .await
                        .map(|_| ())
                }),
            )
        } else {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (local, _) = listener.accept().await.unwrap();
            let local = PendingTcp::new(local);
            (
                Box::new(client),
                tokio::spawn(async move {
                    super::forward_resilient_tcp_client(local, peer_rx, "127.0.0.1", 1234, false)
                        .await
                        .map(|_| ())
                }),
            )
        };
        client.write_all(b"prefix").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), reset_rx)
            .await
            .unwrap()
            .unwrap();
        // Publish a replacement generation while the original client remains open.
        peer_tx.send_replace(Some(super::ForwardPeer::new(&connected, 1, false)));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), bridge)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        drop(client);
        finish_connected_test_peer(connected, accept_task).await;
    }

    async fn finish_connected_test_peer(
        connected: ConnectedPeer,
        accept_task: tokio::task::JoinHandle<()>,
    ) {
        connected.connection.close(0u32.into(), b"done");
        tokio::time::timeout(std::time::Duration::from_secs(5), accept_task)
            .await
            .expect("accept task timeout")
            .expect("accept task panic");
    }

    #[test]
    fn dynamic_forwarding_plan_requests_tcp_connect_caps() {
        let plan = super::ForwardPlan {
            dynamic: vec![crate::commands::socks::parse_dynamic_spec("1080").unwrap()],
            ..super::ForwardPlan::default()
        };
        let mut caps = Capabilities {
            presence: 0,
            shell: None,
            tcp: None,
            udp: None,
            fs: None,
            vpn: None,
            meta: None,
            unix: None,
        };
        plan.augment_caps(&mut caps);
        assert_eq!(caps.presence, 0b0000_0010);
        assert_eq!(
            caps.tcp.unwrap(),
            vec![portl_core::ticket::schema::PortRule {
                host_glob: "*".to_owned(),
                port_min: 1,
                port_max: 65535,
            }]
        );
    }

    #[test]
    fn forwarding_plan_augments_existing_shell_caps() {
        let args = ForwardingArgs {
            local: vec!["8080".to_owned(), "5353/udp".to_owned()],
            remote: vec!["/tmp/local-agent.sock".to_owned()],
        };
        let plan = args.parse("remote-dev", "local-dev").unwrap();
        let mut caps = Capabilities {
            presence: 0b0000_0001,
            shell: Some(ShellCaps {
                user_allowlist: None,
                pty_allowed: true,
                exec_allowed: true,
                command_allowlist: None,
                env_policy: portl_core::ticket::schema::EnvPolicy::Merge { allow: None },
            }),
            tcp: None,
            udp: None,
            fs: None,
            vpn: None,
            meta: None,
            unix: None,
        };
        plan.augment_caps(&mut caps);
        assert_eq!(caps.presence & 0b0000_0001, 0b0000_0001);
        assert!(caps.tcp.is_some());
        assert!(caps.udp.is_some());
        assert!(
            caps.unix
                .as_ref()
                .is_some_and(|unix| !unix.listen.is_empty())
        );
    }
}
