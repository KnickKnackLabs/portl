use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use portl_core::ticket::schema::{Capabilities, MetaCaps, PortRule};

use crate::commands::forwarding::ForwardPlan;
use crate::commands::persistent_forward;
use crate::commands::socks::{DynamicForwardSpec, parse_dynamic_spec};

pub fn run(peer: &str, specs: &[String], dynamic_specs: &[String]) -> Result<ExitCode> {
    if specs.is_empty() && dynamic_specs.is_empty() {
        bail!("at least one -L or -D spec is required")
    }
    let parsed_specs = specs
        .iter()
        .map(|spec| parse_local_spec(spec))
        .collect::<Result<Vec<_>>>()?;
    let parsed_dynamic = dynamic_specs
        .iter()
        .map(|spec| parse_dynamic_spec(spec))
        .collect::<Result<Vec<_>>>()?;
    eprint!(
        "{}",
        render_startup_summary(peer, &parsed_specs, &parsed_dynamic)
    );
    let caps = tcp_caps(&parsed_specs);
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(persistent_forward::run(
        peer,
        ForwardPlan {
            tcp: parsed_specs,
            dynamic: parsed_dynamic,
            ..ForwardPlan::default()
        },
        caps,
    ));
    runtime.shutdown_background();
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalForwardSpec {
    pub bind: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub delta: bool,
}

impl LocalForwardSpec {
    pub(crate) fn local_addr(&self) -> String {
        format!("{}:{}", self.bind, self.local_port)
    }
}

#[allow(clippy::format_push_string)]
fn render_startup_summary(
    peer: &str,
    specs: &[LocalForwardSpec],
    dynamic_specs: &[DynamicForwardSpec],
) -> String {
    let peer = portl_core::diagnostics::redact_arg(peer);
    let local_width = specs
        .iter()
        .filter(|spec| !spec.delta)
        .map(|spec| spec.local_addr().len())
        .max()
        .unwrap_or(0);
    let mut summary = if local_width == 0 && dynamic_specs.is_empty() {
        "TCP forwarding\n".to_owned()
    } else {
        format!("Forwarding through {peer}\n")
    };
    if !specs.is_empty() {
        summary.push_str("\nTCP ports:\n");
    }
    for spec in specs {
        if spec.delta {
            summary.push_str("  -L  /delta (loopback, ordinary TCP if unavailable)\n");
            continue;
        }
        summary.push_str(&format!(
            "  -L  {local:<local_width$} -> {peer}:{}:{}\n",
            spec.remote_host,
            spec.remote_port,
            local = spec.local_addr(),
        ));
    }
    if !dynamic_specs.is_empty() {
        summary.push_str("\nSOCKS5 proxies (no auth, CONNECT only):\n");
        for spec in dynamic_specs {
            summary.push_str(&format!(
                "  -D  {} -> {peer}:requested destination (remote DNS)\n",
                spec.local_addr(),
            ));
        }
    }
    summary.push_str("\nWaiting for connections. Press Ctrl-C to stop.\n");
    summary
}

pub(crate) fn parse_local_spec(spec: &str) -> Result<LocalForwardSpec> {
    let (spec, delta) = match spec.split_once('/') {
        None => (spec, false),
        Some((base, "tcp")) => (base, false),
        Some((base, "delta")) => (base, true),
        Some(_) => bail!("unsupported protocol for portl tcp -L; use /tcp or /delta"),
    };
    // Split from the port end to keep a bracketed IPv6 loopback bind intact.
    let mut parts = spec.rsplitn(4, ':');
    let remote_port = parts.next().unwrap_or_default();
    let (bind, local_port, remote_host) = match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => ("127.0.0.1", remote_port, "localhost"),
        (Some(local), None, None) => ("127.0.0.1", local, "localhost"),
        (Some(host), Some(local), None) => ("127.0.0.1", local, host),
        (Some(host), Some(local), Some(bind)) if !bind.contains(':') || bind == "[::1]" => {
            (bind, local, host)
        }
        _ => bail!("invalid -L spec"),
    };
    if delta {
        if bind != "[::1]"
            && !bind
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            bail!("/delta requires a loopback IP bind address (127.0.0.1 or [::1])");
        }
        if remote_host.is_empty() {
            bail!("/delta requires a remote host");
        }
    }
    Ok(LocalForwardSpec {
        bind: bind.to_owned(),
        local_port: local_port.parse().context("parse local port")?,
        remote_host: remote_host.to_owned(),
        remote_port: remote_port.parse().context("parse remote port")?,
        delta,
    })
}

fn tcp_caps(specs: &[LocalForwardSpec]) -> Capabilities {
    // Only used to mint fresh tickets. Existing tickets keep their signed caps.
    let delta = specs.iter().any(|spec| spec.delta);
    Capabilities {
        presence: if delta { 0b0010_0010 } else { 0b0000_0010 },
        shell: None,
        tcp: Some(vec![PortRule {
            host_glob: "*".to_owned(),
            port_min: 1,
            port_max: u16::MAX,
        }]),
        udp: None,
        fs: None,
        vpn: None,
        meta: delta.then_some(MetaCaps {
            ping: false,
            info: true,
        }),
        unix: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{LocalForwardSpec, parse_local_spec, render_startup_summary, tcp_caps};

    #[test]
    fn delta_is_scoped_to_one_forward_and_requests_only_info_for_discovery() {
        let specs = [
            parse_local_spec("0.0.0.0:9000:db.internal:5432/tcp").unwrap(),
            parse_local_spec("127.0.0.1:18080:private.test:8080/delta").unwrap(),
            parse_local_spec("8080").unwrap(),
        ];
        let summary = render_startup_summary("app-peer", &specs, &[]);
        assert!(summary.contains("  -L  /delta"));
        assert!(!summary.contains("private.test"));
        assert!(!summary.contains("18080"));
        assert!(summary.contains("-> app-peer:db.internal:5432\n"));
        assert!(summary.contains("-> app-peer:localhost:8080\n"));
        let plain = tcp_caps(&specs[..1]);
        assert!(plain.meta.is_none());
        assert_eq!(plain, tcp_caps(&[]));
        let mixed = tcp_caps(&specs);
        assert_eq!(mixed.tcp, plain.tcp);
        assert_eq!(mixed.presence, plain.presence | (1 << 5));
        assert!(mixed.meta.is_some_and(|meta| meta.info && !meta.ping));
    }

    #[test]
    fn delta_rejects_non_loopback_binds_and_ambiguous_suffixes() {
        for spec in [
            "0.0.0.0:8080:host:80/delta",
            "192.0.2.1:8080:host:80/delta",
            "hostname:8080:host:80/delta",
            "[::]:8080:host:80/delta",
            "8080/tcp/delta",
            "8080/delta/tcp",
            "8080/delta/udp",
            "8080::80/delta",
        ] {
            assert!(parse_local_spec(spec).is_err(), "{spec}");
        }
        for spec in [
            "8080/delta",
            "127.0.0.2:8080:host:80/delta",
            "[::1]:8080:host:80/delta",
        ] {
            assert!(parse_local_spec(spec).unwrap().delta);
        }
    }

    #[test]
    fn renders_grouped_tcp_startup_summary() {
        let specs = vec![
            parse_local_spec("8080:3000").unwrap(),
            parse_local_spec("15432:db.internal:5432").unwrap(),
        ];
        assert_eq!(
            render_startup_summary("remote-dev", &specs, &[]),
            "Forwarding through remote-dev\n\nTCP ports:\n  -L  127.0.0.1:8080  -> remote-dev:localhost:3000\n  -L  127.0.0.1:15432 -> remote-dev:db.internal:5432\n\nWaiting for connections. Press Ctrl-C to stop.\n"
        );
    }

    #[test]
    fn renders_dynamic_only_and_mixed_startup_summaries() {
        let dynamic = [crate::commands::socks::parse_dynamic_spec("1080").unwrap()];
        assert_eq!(
            render_startup_summary("vn3", &[], &dynamic),
            "Forwarding through vn3\n\nSOCKS5 proxies (no auth, CONNECT only):\n  -D  127.0.0.1:1080 -> vn3:requested destination (remote DNS)\n\nWaiting for connections. Press Ctrl-C to stop.\n"
        );
        let summary =
            render_startup_summary("vn3", &[parse_local_spec("8080:3000").unwrap()], &dynamic);
        assert_eq!(summary.matches("Forwarding through vn3").count(), 1);
        assert!(summary.contains("-L"));
        assert!(summary.contains("-D"));
    }

    #[test]
    fn parses_bare_port_as_loopback_same_port_tcp() {
        assert_eq!(
            parse_local_spec("8080").unwrap(),
            LocalForwardSpec {
                bind: "127.0.0.1".to_owned(),
                local_port: 8080,
                remote_host: "localhost".to_owned(),
                delta: false,
                remote_port: 8080,
            }
        );
    }

    #[test]
    fn parses_docker_style_port_suffix_for_tcp() {
        assert_eq!(
            parse_local_spec("127.0.0.1:8080:db.internal:5432/tcp").unwrap(),
            LocalForwardSpec {
                bind: "127.0.0.1".to_owned(),
                local_port: 8080,
                remote_host: "db.internal".to_owned(),
                delta: false,
                remote_port: 5432,
            }
        );
    }

    #[test]
    fn parses_two_port_form_as_loopback_remote_host() {
        assert_eq!(
            parse_local_spec("8080:8888").unwrap(),
            LocalForwardSpec {
                bind: "127.0.0.1".to_owned(),
                local_port: 8080,
                remote_host: "localhost".to_owned(),
                delta: false,
                remote_port: 8888,
            }
        );
    }

    #[test]
    fn rejects_udp_suffix_for_tcp_command() {
        let err = parse_local_spec("5353/udp").expect_err("udp suffix should be rejected");
        assert!(err.to_string().contains("portl tcp"));
    }

    #[test]
    fn parses_short_forward_spec() {
        assert_eq!(
            parse_local_spec("3000:host:22").unwrap(),
            LocalForwardSpec {
                bind: "127.0.0.1".to_owned(),
                local_port: 3000,
                remote_host: "host".to_owned(),
                delta: false,
                remote_port: 22,
            }
        );
    }

    #[test]
    fn parses_long_forward_spec() {
        assert_eq!(
            parse_local_spec("127.0.0.1:3000:host:22").unwrap(),
            LocalForwardSpec {
                bind: "127.0.0.1".to_owned(),
                local_port: 3000,
                remote_host: "host".to_owned(),
                delta: false,
                remote_port: 22,
            }
        );
    }
}
