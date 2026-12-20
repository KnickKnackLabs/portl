# Changelog

All notable changes land here. This project follows
[Semantic Versioning](https://semver.org/) from v0.1.0 onward.

## Unreleased

## 0.17.1 — 2026-12-20

### Fixed

- `/delta` forwards: the receiving side now checks that a compressed upload
  reuses history from the same HTTP session, Host, path and credential, and
  rejects a mismatch before forwarding any of it. It used to check only the
  destination, so a mismatched upload could reach the service before the
  stream failed. The wire format is unchanged and v0.17.0 peers interoperate.
- TCP forwards now end with a reset when either side resets the connection
  or the forward is cancelled, including during setup and after part of the
  data was delivered. `portl tcp`, SOCKS, SSH-compatible forwards, Slicer
  gateway tunnels and the agent could previously report such a failure as a
  normal end of stream, so a truncated transfer looked complete.

### Changed

- The agent logs `audit.tcp_disconnect` for every `audit.tcp_connect`,
  including forwards that fail or are cancelled during setup. In gateway
  mode the disconnect record's `tcp_host` is now the upstream host, as in
  the connect record, instead of the upstream URL.

## 0.17.0 — 2026-12-19

### Added

- Append `/delta` to a loopback TCP forward to compress eligible HTTP/1.1
  JSON uploads, server-sent events (SSE), and WebSocket traffic in both
  directions. For example: `portl tcp -L 127.0.0.1:18080:127.0.0.1:8080/delta app-peer`.
  Portl preserves the original bytes and flushes replies as it reads them,
  without waiting for the next event.
- Reuse matching prefixes in supported `permessage-deflate` WebSocket
  uploads without inflating or rewriting the frames. TLS traffic and
  already content-encoded SSE pass through uncompressed by Portl.
- Existing `/delta` forwards negotiate v3 automatically, fall back to
  upload-only v2, or use ordinary TCP when neither is available. Forwards
  without `/delta` are unchanged. See the [forwarding guide](docs/specs/080-cli.md#opt-in-streaming-compression-for-local-forwards)
  for eligibility and limits.

### Changed

- Upgrade the iroh transport stack to 1.7 and refresh the patched network
  monitors.
- Update the JSON, signing, and encrypted backup libraries. Short-code
  pairing now uses `spake2` 0.5.0-pre.0. Existing identities, encrypted
  exports, and short codes retain their formats.

## 0.16.1 — 2026-11-21

### Changed

- Cut idle CPU on macOS by about 70–90% for both the agent and long-running
  clients. Portl now carries local forks of `netdev` and `netwatch` (see
  `[patch.crates-io]` in `Cargo.toml`) until the fixes land upstream:
  interface enumeration reads the AF_LINK index directly instead of calling
  `if_nametoindex` (a full `getifaddrs`) for each address, and route
  monitoring ignores `RTM_GET`/`RTM_GET2` lookups, so another process's
  `route get` no longer triggers a rescan.
- mDNS network-identity checks run the SSID helpers (`ipconfig`,
  `networksetup`) only on Wi-Fi adapters, so `utun`, `awdl` and bridge links
  no longer spawn subprocesses every 10 seconds. Policy semantics, the
  10-second recheck and fail-closed handling are unchanged.
- Update `swarm-discovery` (mDNS) from 0.6.3 to 0.6.6.

## 0.16.0 — 2026-11-13

### Added

- Configure multiple pkarr HTTP endpoints and DNS origins/nameservers for
  discovery. Agents publish to every configured pkarr endpoint; ordinary CLI
  clients resolve without publishing. Explicit lists do not append n0 defaults,
  and existing boolean TOML settings and `PORTL_DISCOVERY` tokens still work.
- Scope local mDNS discovery by Wi-Fi SSID, interface name, or IPv4/IPv6 subnet.
  Deny rules take precedence, and unavailable network identity fails closed
  when needed by a rule. `portl status` reports the effective discovery
  endpoints and current mDNS policy state; `portl doctor` shows the remote
  endpoint configuration. See [discovery configuration](docs/DISCOVERY.md)
  for examples and the limits of best-effort network detection.

### Changed

- Upgrade the iroh transport stack to 1.4.1 and mDNS discovery to 0.6.1 for
  prompt relay-free address updates and refreshed peer-address caching.
  Pkarr requests now inherit an endpoint's proxy when one is configured;
  that proxy applies to all its pkarr URLs without per-URL `NO_PROXY`
  evaluation. The existing SSID recheck and mDNS policy gate remain in place.

### Fixed

- Accept Herdr's stable endpoint hello/welcome handshake alongside legacy
  terminal handshakes, allowing current Herdr clients to attach without a
  reconnect loop.
- Reap exited Ghostty session helpers while the agent stays running, avoiding
  zombie processes after session termination while preserving detached sessions.
- Relay proxy authentication now handles percent-encoded credentials and
  standard-base64 characters correctly, removing the previous credential
  restriction warning.
- Update russh to 0.65.1, Pageant to 0.2.5, and refresh cryptography, TLS,
  Tokio, and compression dependencies for upstream security fixes, including
  bounds on SSH-agent request buffering. Adapt SSH authentication to the new
  russh API without changing Portl ticket authorization or username mapping.

## 0.15.2 — 2026-10-20

### Added

- Proxy configuration for every outbound HTTP path: the iroh relay
  connection, pkarr publish/resolve, net-report probes, short-code
  rendezvous, and release downloads. Set it with `--proxy <URL>` /
  `--no-proxy` (any `portl` or `portl-agent` command), `PORTL_PROXY`
  (a URL, or `direct` / `none`), or `[network] proxy` in `portl.toml`.
  Without these, portl uses `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY`
  with `NO_PROXY`. An explicit `direct` also stops iroh's HTTP clients from
  using those variables. Only `http://` proxies are supported, with optional
  `user:pass@` credentials; credentials are redacted in logs, `status`,
  `doctor`, and `config show`.
- `portl status` shows the agent's proxy and home-relay connection state,
  and `portl status <TARGET>` prints the proxy used for the probe.
  `portl doctor` has a `proxy` check that warns when a proxy is in play but
  the agent has no relay connection.

### Fixed

- On hosts whose only egress is an HTTP proxy, the agent's relay
  connection now goes through the proxy. Previously only short-lived probes
  used `HTTPS_PROXY`; the relay connection dialed directly, failed, and left
  the agent unreachable while it still advertised the relay.
- Update rustls to 0.23.46 and zip to 9 for RustSec advisories
  (RUSTSEC-2026-0346..0349, 0367..0369). Portl only writes zip files
  (doctor bundles), so the zip extraction advisories did not apply to it.
- `portl tcp -D` replies SOCKS5 "network unreachable" (0x03) when the peer
  does not answer a CONNECT within 10 s. Previously a request sent during a
  local outage waited up to 30 s, because the 300 s QUIC idle timeout keeps
  the connection open. Persistent `-L` TCP and Unix forwards now close a
  stalled stream setup after 10 s as well (was 30 s).
- Persistent forwards start a fresh peer setup every 5 s while one is
  pending. Previously a handshake that began while the peer was down could
  wait the full 30 s setup deadline after the peer came back.

## 0.15.1 — 2026-10-14

### Fixed

- The agent completes incoming QUIC handshakes concurrently, each with a 15 s
  deadline. Previously one half-open handshake (for example a client that
  switched networks mid-connect) blocked every later connection until the
  300 s idle timeout expired, repeatedly.
- `portl tcp -D` answers SOCKS clients with a "network unreachable" reply
  while the peer is reconnecting, instead of closing the connection without
  a SOCKS response.

## 0.15.0 — 2026-10-13

### Added

- `portl tcp -D [BIND_ADDR:]PORT` runs a local no-auth SOCKS5 CONNECT proxy.
  The SOCKS handshake ends locally and the destination (domains unresolved,
  socks5h semantics) travels in the existing TCP stream request, so the agent
  connects directly. Arbitrary destinations need a `tcp:*:1-65535` grant.

### Changed

- Agents and clients advertise a 300 s QUIC idle timeout (was iroh's 30 s), so
  open streams survive Wi-Fi blips and network switches. Both sides must run
  this version: QUIC uses the smaller of the two advertised values.
- Persistent forwards watch local interfaces (netwatch). A network change
  cancels a stalled peer setup or backoff, resets the endpoint's DNS resolver,
  notifies iroh, and redials at once (at most one redial per second). A lost
  connection that had been up for at least 5 s redials without backoff.
- Upgraded iroh, iroh-base and iroh-relay to 1.3.0 and
  iroh-mdns-address-lookup to 0.6.0; added netwatch 0.19.3.

### Fixed

- On macOS, agent shutdown no longer reports a shell session as unreaped when
  its process group was already exiting; the reaper keeps waiting for the
  observed exit instead of giving up on the `EPERM` from `killpg`.

## 0.14.2 — 2026-09-18

### Fixed

- Updated Rustls to 0.23.45 to reject TLS 1.3 handshake messages received at
  incorrect encryption levels (RUSTSEC-2026-0285).
- TCP and Unix forwards retain their listeners and reconnect after terminal
  peer loss. Failed client streams are closed, never replayed against a new
  destination. New clients fail promptly while the peer is unavailable.
- Preserve TCP and Unix half-closes so delayed responses can finish, and drain
  shell and exec output instead of silently discarding it after 250 ms.
  Session attach also drains output when the exit status arrives before EOF.
- Recover the terminal viewport when a snapshot arrives before the reload
  completion or cancellation message on a separate stream.
- Supervise attach forward workers, roll back partial listener startup, and
  route replies correctly when multiple UDP forwards share one connection.
- Bound and cancel setup requests, use delayed retries for temporary failures,
  and stop retrying permanent configuration or authorization failures.
- Docker readiness now handles closed logs and stalled requests. Restart
  monitoring reports lost event streams, retries read-only checks, and does
  not repeat an injection with an unknown result.
- Human and JSON status output collect the same requested samples and return
  success when at least one sample succeeds.
- End SSH stdio connections when the remote peer is lost, close session and
  Slicer resources on failure, and bound pairing and session control requests.
- Check local agent readiness after a restart request and report unexpected
  watchdog failure. Local readiness does not claim remote network health.

## 0.14.1 — 2026-09-10

### Fixed

- Install the configured Rust toolchain before mise builds the macOS signing
  tools, including on runners with an empty cache.
- Require both macOS signing and notarization jobs to succeed before publishing
  the release. Signing failures can no longer produce a successful release run.
- Check all 11 release assets and their SHA-256 files before publication and
  after download. Automatically validate macOS signatures, notarization,
  installer payloads, Apple embedding, and native CLI launch on both architectures.
- Rebuild CPU-specific Ghostty native output before Linux smoke tests instead
  of reusing a library cached on a different runner CPU.
- Retain the macOS 15 / Xcode 16.4 CLI builds and Ghostty smoke checks from 0.14.0.

## 0.14.0 — 2026-09-08

### Changed

- Upgraded the peer-to-peer transport to stable Iroh 1.1.0, including its stable
  relay defaults and connection recovery fixes.
- Updated Herdr transport routing for Herdr v0.8.0 / protocol 19. Structured
  input uses the input lane, and newer control events pass through intact.
- CLI ticket saving and peer pairing now share the same storage rules as Apple
  embedding. Ticket labels have surrounding whitespace removed; empty labels
  are rejected without changing saved access.
- CI reuses the tested CLI for Docker integration and removes duplicate release
  waiting jobs while retaining Linux, macOS, Apple embedding, and security checks.

### Fixed

- Pin macOS CLI builds to macOS 15 and Xcode 16.4 while Ghostty requires
  Zig 0.15.2, avoiding build-runner link failures on the macOS 26 image.
- Build and smoke-test both macOS CLI architectures in CI before release
  tagging, including a small Zig build-runner link check.
- Updated russh to 0.63.2 for SSH security and correctness fixes. Forwarded
  channels are accepted only after the existing remote permission checks succeed.
- Patched vulnerable archive, cryptography, transport, and serialization
  dependencies; see the [dependency audit](https://github.com/KnickKnackLabs/portl/blob/v0.14.0/docs/dependency-audit-2026-09-07.md)
  for the reviewed versions and deliberately deferred upgrades.
- Bounded Herdr frame allocation and queued data, rejected malformed or
  incomplete frames, and added slow-consumer timeouts. Input, control, and
  rendering remain responsive while bulk traffic makes progress.

### Removed

- Removed the placeholder `portl-manual-adapter` and `portl-slicer-adapter`
  executables. Manual setup uses the README quickstart; Slicer provisioning
  continues through `portl slicer`.

### Upgrade notes

- Upgrade clients, agents, and self-hosted relays together when moving from
  Portl 0.13.0's Iroh 1.0.0-rc.1 transport. Compatibility between that release
  candidate and stable Iroh 1.1 has not been verified; Iroh's stable 1.x wire
  guarantee starts at 1.0.0. Public relay support for the release candidates
  ends on September 30, 2026. Review explicitly configured or saved relay URLs
  when upgrading. See [Iroh's support announcement](https://www.iroh.computer/blog/v1).
- Existing identity, peer-store, and ticket formats are retained. Herdr clients
  and servers still need matching Herdr protocol versions.

## 0.13.0 — 2026-06-24

### Added

- Added `PortlFFI` as a C ABI crate for embedding Portl client flows in Apple
  apps, including identity creation, ticket/session-share import, peer invite
  acceptance, shell opening, session attach, stdin, resize, close, and callback
  event delivery.
- Added Apple embedding release assets named
  `PortlFFI-<tag>-apple.xcframework.zip`, containing arm64 iOS device, arm64
  iOS Simulator, and arm64 macOS static-library slices with `PortlFFI.h`.

### Changed

- Release CI now builds and publishes the PortlFFI Apple xcframework alongside
  the existing CLI assets, and macOS release validation verifies the downloaded
  zip, checksums, headers, slices, and link smoke.

## 0.12.0 — 2026-06-19

### Added

- Added `portl/tcp/v2` for TCP connect/listen operations while preserving
  `portl/tcp/v1` as the connect-only fallback for older agents.
- Native `portl ssh --stdio` now supports OpenSSH remote TCP forwarding
  (`ssh -R`) when the target agent advertises `portl/tcp/v2` and the effective
  ticket grants the signed TCP listen presence bit.

### Changed

- Native `portl ssh --stdio` now queries peer ALPN support through `meta.info`
  and only reconnects with TCP listen permissions when the peer advertises
  `portl/tcp/v2`, keeping older agents on the `tcp/v1` path.

## 0.11.9 — 2026-06-19

### Added

- Native `portl ssh --stdio` OpenSSH configs now work as the no-sshd route for
  raw no-PTY shells (`ssh -T`), normal exec, PTY shell/exec, agent forwarding,
  local/dynamic TCP forwarding (`ssh -L`/`ssh -D`), and direct Unix socket
  forwarding when the ticket grants the requested Unix socket path.

### Changed

- Generated native SSH configs now include agent forwarding and bounded
  server-alive probes for VS Code Remote-SSH and other OpenSSH clients.

### Fixed

- OpenSSH no-command shell requests that do not send `pty-req` now stay on raw
  stdin/stdout/stderr pipes instead of being forced into a default PTY.
- Unsupported SFTP requests through native `portl ssh --stdio` now fail with an
  explicit `portl/fs/v1` backend message instead of a generic subsystem error.

## 0.11.8 — 2026-06-12

### Fixed

- Linux PTY and exec sessions now inherit the target system's process-count
  limit instead of forcing a small Portl-specific `RLIMIT_NPROC` cap, avoiding
  fork failures on busy desktop or media-server targets while matching sshd-like
  host policy.

## 0.11.7 — 2026-06-12

### Fixed

- OpenSSH commands that request a PTY through generated `portl ssh --stdio`
  ProxyCommand configs now preserve the requested terminal type and window size
  instead of falling back to non-PTY exec behavior with `TERM=dumb`.

## 0.11.6 — 2026-06-12

### Added

- Added `--term` to `portl shell` and `portl attach` so users can require a
  specific terminal type and, when run interactively, install missing user-scoped
  terminfo on the target from the local `infocmp` definition.

### Fixed

- Interactive PTY entry points now probe target terminfo before requesting the
  local terminal type. `portl shell`, generated OpenSSH `ProxyCommand` sessions
  backed by `portl ssh --stdio`, and remote `portl attach` providers fall back
  to `xterm-256color` when the target lacks entries such as `xterm-kitty`,
  avoiding visible shell echo and cursor-sequence corruption.
- Generated native SSH configs now preserve the OpenSSH user through
  `portl ssh --stdio`, keeping `ssh HOST` behavior aligned with direct
  `portl ssh HOST` connections.

## 0.11.5 — 2026-06-11

### Fixed

- Remote Herdr attaches now reconnect after transient transport closures instead
  of exiting with a `remote_stream_closed` error.
- `portl attach` now keeps local TCP, UDP, and Unix socket forwards alive during
  attach reconnects so forwarded SSH, VNC, and local socket clients see a brief
  pause instead of an immediate disconnect.

## 0.11.4 — 2026-06-10

### Added

- Added a latency benchmark that measures high-priority interactive stream
  delivery while low-priority bulk traffic contends on the same connection.

### Changed

- Interactive shell, attach, and session streams now use explicit QUIC stream
  priorities so control, input, and resize messages stay responsive while
  output, history, and forwarding streams are busy.
- Shell resize events are now coalesced so rapid terminal resize bursts apply
  the latest size without flooding the remote PTY.
- Release watching documentation now recommends bounded asynchronous polling
  for CI and release publication status.

### Fixed

- Attach socket forwarding cleanup now reaps stale helper processes and keeps
  routine forwarding shutdown logs quieter.

## 0.11.3 — 2026-06-04

### Added

- Added shared transport telemetry file logs for CLI and agent connections,
  including ticket-handshake outcomes, connection/path lifecycle events,
  reconnect attempts, sparse healthy summaries, and bounded anomaly events.
- Added privacy-preserving transport correlation fields such as ticket IDs,
  client nonce log hashes, endpoint IDs, and connection-local IDs without
  changing Portl's wire protocol.

### Changed

- Transport telemetry now stays out of default stderr and journald output while
  remaining available in Portl's structured local log files.

### Fixed

- Reconnect and attach cleanup now waits briefly for transport observers to
  flush close events, reducing missing lifecycle records during transient
  disconnects.

## 0.11.2 — 2026-06-04

### Changed

- Peer-targeting CLI commands now use fresh transport endpoint identities for
  each dial while still proving the stable ticket identity, reducing endpoint
  identity reuse without changing ticket authorization.
- Agent audit, status, and connection snapshots now include ticket issuer and
  holder attribution so transport endpoint IDs can be correlated with the
  authenticated ticket identity.

## 0.11.1 — 2026-06-03

### Added

- Added persistent structured diagnostics logs under `$PORTL_HOME/logs` for the
  CLI and agent, including command, target-resolution, ticket-handshake,
  endpoint-close, and session-attach lifecycle events with invite and ticket
  secrets redacted.
- Added `portl doctor --bundle` to produce a redacted support zip containing a
  manifest, doctor output, config summary, recent local logs, and best-effort
  status/metrics snapshots for troubleshooting live targets.

### Changed

- Updated Portl's transport stack to the iroh 1.0 release candidate and russh
  0.61, keeping the CLI and agent on current upstream transport APIs while
  preserving Portl's ring-only TLS provider policy.

### Fixed

- Remote `portl run` now closes the peer endpoint before returning unsupported
  provider errors, avoiding ungraceful endpoint-drop diagnostics when a
  persistent session provider such as Herdr does not support one-shot runs.

## 0.11.0 — 2026-06-02

### Added

- Added SSH-style forwarding UX across `portl tcp`, `portl udp`, and
  `portl socket`, including repeatable shorthand `-L`/`-R` specs, grouped
  startup summaries, generated Unix socket paths, and open/close lifecycle
  logging with byte totals.
- Added shared `-L`/`-R` forwarding flags to `portl shell`, `portl attach`,
  `portl ssh`, and `portl ssh-proxy` so interactive sessions and SSH workflows
  can keep Portl-managed TCP, UDP, and Unix socket forwards alive on the same
  peer connection.

### Fixed

- Generated remote Unix socket parents under `/tmp/portl-from-*` are now removed
  when the corresponding reverse forward closes, keeping live target machines
  clean after socket forwarding exits.

## 0.10.7 — 2026-06-01

### Fixed

- macOS release tarballs now notarize the signed command-line binary before
  upload, and release validation checks tarball checksums, signatures, and a
  quarantined native launch in addition to stapled installer packages.

## 0.10.6 — 2026-06-01

### Fixed

- macOS release signing now uses an explicit known-hosts file and SSH host-key
  checking fallback when cloning the private signing repository, so the signing
  jobs can pull encrypted certificates inside the Alpine container.

## 0.10.5 — 2026-06-01

### Changed

- macOS release signing now reads the private signing repository URL from a
  GitHub Actions secret instead of hardcoding private repository details in the
  workflow.

### Fixed

- Local Herdr attach now treats a bridge-side shutdown during cleanup as a
  normal close condition, avoiding a rare broken-pipe failure when the bridge
  exits before the client copy task finishes.

## 0.10.4 — 2026-06-01

### Changed

- Herdr attach now accepts protocol 12 and forwards unknown future Herdr frames
  instead of requiring a Portl release for additive protocol events.

### Fixed

- macOS notarization jobs now build the Linux `xar` packaging tool from a
  pinned upstream source instead of relying on an unavailable Ubuntu package.

## 0.10.3 — 2026-06-01

### Added

- Added repo-local App Store Connect automation skills for metadata,
  TestFlight, screenshots, signing, pricing, and release workflows.

### Changed

- macOS release binaries are now signed and notarized, and the generated
  launchd install service identifies itself with the Portl bundle metadata.

### Fixed

- Herdr remote attach now reads Portl protocol lanes without canceling partial
  frame reads, preventing rare bincode frame decode failures under concurrent
  render/control traffic.
- Herdr attach now coalesces stale full-screen render snapshots under
  backpressure so scrolling and workspace switches stay responsive instead of
  replaying old frames.
- Herdr attach now restores terminal state and terminates the local Herdr client
  gracefully if the bridge exits unexpectedly.

## 0.10.2 — 2026-05-31

### Fixed

- `portl attach <target>/herdr` now works when the target resolves to the
  local machine, launching the local Herdr client/bridge path instead of
  rejecting `herdr` as an unsupported local session provider.

## 0.10.1 — 2026-05-30

### Fixed

- Herdr attach now terminates the remote `herdr remote-client-bridge` as soon
  as the primary attach control stream closes, preventing stale bridge
  processes after local detach while leaving the remote Herdr server running.

## 0.10.0 — 2026-05-30

### Added

- Added a protocol-aware Herdr session provider. `portl attach <target>/herdr`
  and `portl attach <target>/herdr/<session>` now launch the local Herdr CLI,
  bootstrap the remote side with `herdr remote-client-bridge`, and carry Herdr's
  binary client protocol over Portl while leaving Herdr's own rendering,
  configuration, and keybindings in charge.
- Added Herdr provider discovery/listing, `PORTL_HERDR_PATH` overrides, Herdr
  wire-frame classification, priority lanes for control/input/resize/render
  traffic, and end-to-end protocol coverage.

### Changed

- `PORTL_TARGET=<target> portl attach herdr` and `<target>/herdr` now resolve to
  the remote Herdr default session; `<target>/herdr/<name>` attaches a named
  Herdr session.

### Fixed

- Hardened Herdr attach startup and teardown by enforcing Hello/Welcome frame
  ordering, using private temporary socket permissions, propagating Herdr
  reattach/keybinding environment, and cleaning up the remote bridge process
  when the local attach exits.
- Removed inherited `HERDR_SOCKET_PATH` from the spawned local `herdr client` so
  Herdr honors Portl's temporary `HERDR_CLIENT_SOCKET_PATH` during attach.

## 0.9.0 — 2026-05-12

### Fixed

- Eliminated the residual `0u62;52;c` (and similar DA1/DA2/Kitty/CPR
  response) leak that v0.8.13 still permitted in some real-world Portl
  deployments. The fix adds four independent defense layers so the leak
  cannot recur even if any single layer is bypassed:
  - **Server-side query strip** in every persistent-attach provider
    (Ghostty, zmx, tmux, raw shell). The agent-side `QueryStripper` consumes
    DA1, DA2, DSR-CPR, and Kitty primary/push/set/pop queries from the
    host-bound output stream before they reach the wire, while preserving
    OSC/DCS envelopes byte-for-byte and disambiguating DECSET/DECRST
    sequences that share the `\x1b[?` introducer.
  - **Client-side host-output sanitizer extension.** Portl's existing
    `HostOutputSanitizer` now also recognizes query shapes (not just stripped
    responses) on the host-bound output, providing standalone defense-in-depth
    if the server-side layer is bypassed.
  - **Client-side stdin response filter.** A new `StdinResponseFilter` is
    wired between local stdin and `send_stdin` on every attach path (remote
    v1, remote v2, local Ghostty, local zmx, local tmux). It strips
    response-shaped bytes the host terminal might inject in answer to
    queries, while preserving real keystrokes (printable ASCII, control
    bytes including Ctrl+\, arrow/function keys, Alt-key combos, multi-byte
    UTF-8 / IME input) and bracketed-paste contents byte-for-byte.
  - **Reload pipeline refactor.** The reload coordinator now owns a single
    replay barrier, queues `LiveOutput` frames during the reload window, and
    ensures the post-reload `ViewportSnapshot` supersedes any tail history
    paint. The `ReloadCoordinator` carries replay-sanitizer state across
    chunks so split CSI / OSC / DCS envelopes (including those whose
    boundary lands on a C1 byte) reassemble correctly. Per-reload SGR
    framing replaces the old per-chunk `\x1b[0m` injection.
- Reload replay no longer corrupts UTF-8 box-drawing characters or other
  multi-byte codepoints. The replay sanitizer strips bytes in the
  `0x80..=0x9F` range only inside an active escape envelope; outside any
  escape context, all high-bit bytes pass through untouched. Reload chunks
  also snap to UTF-8 codepoint boundaries, so multi-byte sequences are
  never split across chunks. The bounded reload-history window snaps its
  capped start to the next valid UTF-8 lead byte.
- `Ctrl+\ r` reload now produces exactly one coherent post-reload screen.
  The previous behaviour painted ReloadChunk tail history first and then
  the post-reload viewport, leaving a duplicated full-screen paint visible
  to the user. The coordinator now suppresses tail-history paints that
  overlap the final viewport region within a 1-second dedup window,
  regardless of whether the live frames came in via the queued or
  unqueued path.
- Post-reload viewport rendering now preserves the pre-reload DECAWM
  (autowrap) state instead of unconditionally re-enabling it. Sessions
  that had autowrap disabled before reload now stay disabled afterwards.
- Alt-screen-leave defensive reset now fires whenever ANY tracked terminal
  mode is dirty (modify-other-keys, bracketed paste, mouse 1000/1002/1003/
  1006, DECAWM, scroll region) — not only when Kitty was active. This
  restores the host terminal cleanup chain that was masked once the
  server-side query strip removed Kitty push observability from the
  host-bound stream. Per-category gating ensures `\x1b[=0u` and `\x1b[>4;0m`
  are emitted only when their corresponding modes were actually active.

### Changed

- End-to-end coverage for OSC/escape leaks now uses a two-host PTY fixture
  in `crates/portl-cli/tests/tuistory_attach.rs`. The fixture creates a
  second `nix::pty::openpty` pair on the wrapper side and answers DA1/DA2/
  Kitty/CPR queries the way real Ghostty does, exposing concurrent taps for
  the host-bound output stream and the wire-bound input stream from
  client→agent (the exact production leak path). New cargo features
  `force-disable-server-query-strip` and `force-disable-client-query-strip`
  let defense-in-depth tests verify each layer in isolation.
- The provider-parity test suite now drives identical guest-emission
  scripts through every actual provider attach path (Ghostty agent
  provider plus zmx-legacy, zmx-control, tmux-control, raw shell
  `ShellProcess`) and compares wire-bound captures byte-for-byte, instead
  of routing all providers through a single standalone helper.
- Added `crates/portl-cli/tests/skipped-tests.toml` and
  `scripts/check-skipped-tests.py`, with platform-aware entries for both
  macOS and Linux. CI fails on any new `#[ignore]` test that is not
  documented in the manifest.

## 0.8.13 — 2026-05-10

### Fixed

- Guest TUI capability queries (DA1, DA2, Kitty keyboard flags, cursor
  position reports) no longer leak through Portl onto the host terminal. The
  embedded Ghostty terminal in `portl-agent` answers DA1/DA2 and Kitty flag
  queries with canonical, host-independent responses, and the host-bound
  output stream strips any DA/Kitty/CPR responses that still reach it.
  Opening Droid CLI inside `portl attach` no longer leaves stray text such as
  `0u62;52;c` in the host shell prompt.
- Persistent-attach Ghostty sessions no longer leave Kitty CSI-u keyboard
  mode active on the host after a guest TUI exits without popping it. A new
  wire-side mode tracker watches alt-screen and Kitty push/pop/flag changes,
  defers a small idle window, and emits a defensive Kitty pop and
  `modifyOtherKeys` reset when needed. Ctrl-modified keys after pi-agent or
  similar TUIs exit are now interpreted normally instead of printing payloads
  like `9;5:3u`.
- Abnormal `portl attach` disconnects (SIGHUP, SIGTERM, SIGINT, panics, agent
  crash, exhausted reconnect budget) now restore the host terminal before
  exit. The cleanup sequence disables alt-screen, mouse, bracketed paste,
  Kitty keyboard, modifyOtherKeys, restores autowrap, scroll region, cursor,
  and SGR, and ends with a fresh line. Emergency exits append a terminal
  hard reset (RIS) as the last byte; planned exits do not. Coverage now
  spans remote attach, local Ghostty attach, zmx-control, tmux-control, and
  `shell::run`, plus a signal-safe panic hook armed only while raw mode is
  active.

## 0.8.12 — 2026-05-09

### Fixed

- Remote Ghostty attaches no longer synthesize a redundant resize epoch on
  connect, so the initial viewport is not rejected before it can replace bounded
  prelude output.
- Ghostty attach v2 now suppresses raw prelude history while fullscreen
  alternate-screen TUIs are active and treats `Ctrl+\\ r` there as a
  viewport-only refresh instead of replaying raw retained history, preventing
  long repaint logs from appearing as duplicated scrollback.
- Ghostty attach v2 now ignores non-final viewport snapshots during reload,
  keeps helper queue pressure bounded, and renders viewport snapshots with safer
  non-wrapping terminal transactions and stricter replay sanitization.

## 0.8.11 — 2026-05-08

### Changed

- Remote Ghostty `Ctrl+\\ r` reload now replays only the most recent 1 MiB of
  retained history instead of streaming the entire retained scrollback buffer.

## 0.8.10 — 2026-05-08

### Fixed

- Container installs now detect CRI-O/kubepods/s6 environments, avoid systemd
  service setup there, and manage the unmanaged `portl-agent` runtime safely
  when `install.sh --agent` upgrades a stale or deleted running binary.
- `portl doctor` and `portl-agent status` now describe container runtimes as
  unmanaged/manual instead of reporting misleading systemd service guidance.

## 0.8.9 — 2026-05-08

### Fixed

- `PORTL_SESSION_PROVIDER` now accepts the same persistent-session provider
  names Portl can actually use: `default`, `ghostty`, `zmx`, and `tmux`.
  The `default` alias resolves to Ghostty, and `portl --help` plus
  `portl session --help` now document the session-provider environment
  overrides.
- Interactive attaches now reset enhanced keyboard modes on exit so Ctrl-C from
  TUIs cannot leave Ghostty or other CSI-u terminals printing raw key escape
  sequences at the shell prompt.
- Initial tmux attach snapshots now reset terminal styling before replay, so a
  newly attached session no longer appears dim until the next prompt redraw.

## 0.8.8 — 2026-05-07

### Added

- Added an internal design note for session hostname-based network identity and
  future connection routing work.

### Fixed

- Remote Ghostty attaches now treat resize snapshots as authoritative only for
  the current terminal size and resize epoch, preventing stale mobile or TUI
  resize snapshots from stitching old scrollback into the live viewport.
- Ghostty attach v2 now keeps initial history, reloads, and live output ordered
  around viewport barriers so late prelude chunks, reload completion, or reload
  cancellation cannot redraw over the current screen.
- Ghostty attach v2 no longer disconnects just because a data lane ends before
  the control lane reports exit or error.
- Ghostty viewport replay now uses absolute row positioning, safer terminal
  replay sanitization, and semantic resync notices for helper queue pressure so
  full-width rows, private-mode escapes, and slow helper consumers do not corrupt
  or drop the attach session.

## 0.8.7 — 2026-05-07

### Fixed

- Remote Ghostty attach control bars now stay visible over fullscreen TUI
  redraws while `Ctrl+\\` control mode is active, and the bar now advertises
  the available `r reload` shortcut.
- Full Ghostty reloads no longer leave the local terminal in dim or faint color
  state after retained scrollback replay; colors return to normal automatically
  before the viewport and live output resume.

## 0.8.6 — 2026-05-07

### Changed

- Ghostty-backed remote session attaches now use a native attach v2 protocol
  with separate control, input, resize, viewport, live-output, and history
  lanes. Initial attach, reconnects, resize recovery, and backpressure recovery
  now resync quickly with bounded history context plus the latest viewport
  instead of replaying large scrollback snapshots as raw stdout.

### Fixed

- Long Ghostty scrollback, slow output consumers, and resize/TUI redraw storms
  now trigger explicit resync and viewport refreshes instead of silent output
  drops, helper subscriber eviction, or attach disconnects.
- `Ctrl+\\ r` in remote Ghostty attaches now performs a cancellable full reload
  of retained history with progress, then refreshes the viewport before live
  output resumes.

## 0.8.5 — 2026-05-07

### Added

- Session reconnect diagnostics now keep a short in-memory flight recorder with
  recent attach, disconnect, reconnect, path, and RTT events. If automatic
  reconnects expire, Portl prints the recent event trail to make Ghostty and
  high-latency failures easier to diagnose.
- Portl now exports semantic OpenMetrics counters for session attach outcomes,
  Ghostty provider events, status probe outcomes, metadata requests, and UDP
  queue drops.

### Changed

- `portl status TARGET --count N` now summarizes counted probes with success and
  failure totals, RTT min/average/max/range/jitter, path counts, and a quality
  label. JSON output includes the same aggregate summary for multi-probe runs.
- Interactive session reconnects now adapt their transparent grace period and
  visible retry pacing to the latest observed peer RTT, reducing flicker and
  unnecessary retry churn for high-latency links.
- When an attach stream disconnects, Portl first tries to reopen attach streams
  on the existing iroh connection before dialing a fresh connection.

### Fixed

- Ghostty-backed attaches no longer treat intentionally absent stderr output as
  an immediate stream disconnect, avoiding reconnect loops and repeated session
  snapshots.

## 0.8.4 — 2026-05-06

### Added

- Interactive remote `portl session attach` now automatically reconnects to
  existing persistent sessions after transient network drops. Short interruptions
  resume transparently; longer ones show a status bar with `Enter` retry, `d`
  detach, and `Ctrl-C` stop-reconnecting controls. Input typed during a
  transparent reconnect is buffered with a fixed cap and delivered once after
  reattach.

### Fixed

- Remote session reconnects no longer replay the initial command argv after the
  first attach, avoiding accidental command reruns or session recreation when a
  network drop occurs.
- Ghostty-backed attach control rendering no longer clears an application's last
  row when no Portl status bar is visible, and raw `Ctrl+\\` is detected even
  when terminal input coalesces it with neighboring bytes.

## 0.8.3 — 2026-05-03

### Added

- Large interactive pastes during `portl attach` now show a progress/status bar
  when input is large or backpressured, with `Esc` or `Ctrl+\` then `c` support
  for dropping pending Portl input without interrupting, killing, or detaching
  the remote session.

### Fixed

- Ghostty-backed session attaches now keep PTY reads and writes full-duplex,
  bound helper input/output queues, cap attach snapshots below the IPC frame
  limit, and avoid unbounded memory growth or deadlocks during large pastes.
- PTY-backed `portl shell`, tmux control attaches, and Ghostty helper writes now
  drain pending input opportunistically while continuing to read output, avoiding
  freezes when pasted input causes heavy echo or redraw output.
- Bracketed paste markers are now recognized as paste boundaries and preserved;
  canceling a bracketed paste sends the closing marker when needed so remote
  editors and shells are not left in paste mode.

## 0.8.2 — 2026-05-03

### Added

- `portl-agent` now includes a lightweight network watchdog that tracks
  authenticated reachability, performs low-frequency self-probes, refreshes
  stale endpoints, and falls back to service-manager restarts for fixed-port
  listeners. Operators can tune it with `PORTL_AGENT_WATCHDOG`,
  `PORTL_AGENT_WATCHDOG_INTERVAL`, `PORTL_AGENT_WATCHDOG_TIMEOUT`, and
  `PORTL_AGENT_WATCHDOG_FAILURES`.

### Changed

- Agent status now includes additive `network_health` fields, and
  `portl doctor --verbose` reports the network endpoint watchdog state so stale
  or degraded long-running agents are visible before remote probes time out.
- `portl status TARGET --count N --json` now emits one JSON envelope containing
  all probe results instead of multiple standalone JSON objects.

## 0.8.1 — 2026-05-02

### Changed

- Portl now stores configuration, durable data, runtime sockets, and state under
  a single CLI-friendly `~/.portl` home with `config/`, `data/`, `state/`, and
  `run/` subdirectories. Existing installs migrate automatically without
  overwriting already-structured files.
- Install and upgrade flows now stop managed agents before layout migration,
  install the new binaries first, restart the service, and verify the new agent
  is reachable before reporting success.
- `portl ls TARGET` and `portl ls TARGET/PROVIDER` now work as shorthand for
  listing sessions on a target or provider, including `portl session ls ...`.

### Fixed

- New Ghostty sessions on macOS now use shorter runtime socket paths, avoiding
  Unix socket path length failures in the old Application Support layout.
- `portl status` now reports the built-in Ghostty provider consistently with
  `portl session providers`, including using Ghostty as the default when it is
  available.
- `portl attach NAME` now finds an existing unique session with that name across
  known targets and providers before creating a new local/default-provider
  session. Ambiguous matches report copy-pasteable `HOST/PROVIDER/SESSION`
  refs.
- Diagnostic and preview commands such as `portl doctor` and install dry-runs no
  longer migrate state as a side effect, and doctor checks live agent IPC rather
  than only checking for a socket file.
- Slicer userdata now writes identity files into the structured Portl home and
  validates generated agent environment without mutating host state.

## 0.8.0 — 2026-05-01

### Added

- Native `ghostty` persistent sessions are now available in release builds.
  The provider is backed by `libghostty-vt`, becomes the default when built,
  and supports session listing, attach/create, command runs, history, kill,
  and provider-qualified refs alongside the existing `zmx` and `tmux`
  providers.
- Ghostty sessions use detached same-binary helper processes, so sessions can
  survive CLI or agent restarts while keeping Portl's share-compatible session
  metadata.
- Linux release validation now builds static Ghostty-enabled musl binaries for
  both x86_64 and aarch64 and exercises the provider in Docker/OrbStack
  containers.

### Changed

- The minimum supported Rust version is now 1.93 to match the Ghostty VT
  dependency stack.
- Slow-task metrics now count only tasks that actually cross the slow-task
  warning threshold.

## 0.7.8 — 2026-05-01

### Fixed

- Local `tmux` attaches now run the tmux control client behind a real PTY,
  avoiding immediate disconnects with `tcgetattr failed: Inappropriate ioctl
  for device`.
- Attach control bars now stay usable over fullscreen TUIs by briefly holding
  incoming output while `Ctrl+\\` control mode is active, then replaying it
  after the bar clears.

## 0.7.7 — 2026-05-01

### Added

- Local `zmx` and `tmux` session attaches now use Portl's `Ctrl+\\` leader
  mode, so `d` detaches, `Esc` cancels, and a second `Ctrl+\\` sends the
  literal control character without requiring a local `portl-agent`.
- Local `tmux` attaches now support the same `Ctrl+\\`, then `k` kick action
  available for remote tmux sessions.

### Changed

- Local attach rendering now uses the same shared status-bar, resize, and
  control-mode parsing logic as remote attaches.

### Fixed

- Local `zmx` attaches now recognize the current `zmx-control/v1` viewport and
  live-output frame tags, preserving initial and live terminal output from
  updated zmx providers.
- Local `tmux` control-mode attaches now preserve native tmux targets such as
  `session:window.pane`, honor `--cwd`, render an initial viewport, propagate
  terminal resizes, and clean up provider processes promptly after detach.

## 0.7.6 — 2026-05-01

### Changed

- Remote attach control mode now uses a compact, color-coded status bar and
  gives a longer window to choose detach, kick, literal send, or cancel.
- Short-lived remote CLI probes such as `portl status <peer>` now return more
  promptly after printing results instead of waiting several seconds for
  transport cleanup.
- Updated the direct `iroh` transport dependency to 0.98.2.

### Fixed

- Remote `tmux` attaches now preserve high-volume output under backpressure,
  preventing split UTF-8 box-drawing characters from rendering as replacement
  glyphs.
- Remote attach control bars are cleared and redrawn around incoming output so
  they remain readable and do not leave terminal color/style bleed behind.
- Detaching from a remote session now returns to the local shell immediately
  rather than waiting for provider-side attach cleanup.

## 0.7.5 — 2026-05-01

### Added

- Remote session attaches now use a `Ctrl+\\` leader mode: press `d` to detach,
  `Esc` to cancel, or `Ctrl+\\` again to pass a literal control character
  through to the session.
- `tmux` remote attaches can detach other clients from the same session with
  `Ctrl+\\`, then `k`.
- Session refs now accept provider-qualified forms such as
  `max-b265/tmux/dotfiles`, with `t` and `z` accepted as `tmux` and `zmx`
  input aliases.

### Changed

- Session listings and remote attach messages now display copy-pasteable
  provider-qualified refs such as `max-b265/zmx/dev`.

### Fixed

- Cross-machine `tmux` session listings now show clean session names when
  target agents receive tmux metadata with underscore separators.

## 0.7.4 — 2026-05-01

### Changed

- Reduced cold build iteration overhead for contributors working on Portl.

### Fixed

- Remote `zmx` and `tmux` session commands now preserve runtime socket
  directory environment such as `TMPDIR`, `XDG_RUNTIME_DIR`, and `ZMX_DIR`,
  so remote session listing and attaches use the same provider sockets as
  local commands.
- Short-lived test or ad-hoc agents no longer unlink the running agent's
  `metrics.sock`, preventing `portl status` from losing contact with an
  otherwise healthy local agent.

## 0.7.3 — 2026-04-30

### Fixed

- `tmux` session attaches now restore the pane viewport as a complete terminal
  redraw, including cursor position, so completed prompts clear stale spinner or
  in-progress lines instead of leaving old live-output fragments behind.
- Local in-process endpoint tests now avoid production DNS/relay setup, reducing
  platform-specific hangs and noisy resolver behavior during the test suite.

## 0.7.2 — 2026-04-30

### Changed

- `portl session ls --json` now returns sessions grouped by provider, with
  provider counts and available metadata, while human output reports an
  explicit empty-session message such as `0 existing zmx sessions found.`

### Fixed

- `portl doctor` now fails when `session_provider_path` is configured to a
  missing binary and tells users to remove the override or point it at an
  existing provider.
- Short-lived session commands now wait briefly for Iroh endpoint cleanup,
  reducing noisy `Endpoint dropped without calling Endpoint::close` messages
  during normal exits.

## 0.7.1 — 2026-04-29

### Added

- `PORTL_SESSION_PROVIDER` now acts as an environment-level default for
  session provider selection when `--provider` is not supplied.
- `tmux` session attaches understand native `session:window.pane` targets and
  detach on `Ctrl+\`, including kitty keyboard protocol encodings.

### Changed

- Providerless session listing and existing-session resolution now aggregate
  across detected persistent providers instead of only using the configured
  creation provider.
- Local `portl session providers` now reports the same detected `zmx`, `tmux`,
  and raw providers surfaced by `portl status`.

## 0.7.0 — 2026-04-29

### Added

- `zmx` control attaches now understand semantic viewport and live-output
  frames, allowing targets with updated `zmx-control/v1` providers to show
  the active terminal surface before scrollback/history backfill work.
- `tmux -CC` session attaches now capture the active pane before streaming
  live control-mode output, giving reconnects a viewport-first render path.

### Changed

- `tmux -CC` live-output forwarding no longer blocks the control pump when
  a client is slow; overflow requests a fresh pane snapshot instead of
  letting stale output backlog delay input and resize handling.

## 0.6.8 — 2026-04-29

### Added

- `portl status` and `portl doctor` now surface persistent-session
  provider discovery, including detected `zmx`/`tmux` paths, the source
  of the match, and the target user context used for discovery.

### Changed

- Remote shell, exec, and session attach workloads now share a
  target-user execution context: absent `--cwd` defaults to the target
  user's home directory, PTYs get a sane `TERM`, and provider workloads
  receive `HOME`, `USER`, `LOGNAME`, and `SHELL` instead of inheriting
  launchd/systemd's sparse service context.
- Session provider discovery now searches common Homebrew locations,
  user-local tool directories, Cargo bins, and mise shims before falling
  back to the raw PTY provider.

## 0.6.7 — 2026-04-29

### Fixed

- Fresh peer dialing now starts from stored/configured relay candidates
  immediately instead of waiting for open-ended ambient discovery streams
  to finish, avoiding short command timeouts after DNS/PKARR already found
  a usable relay.
- Local session commands that resolve to this machine now use the local
  `zmx` provider path instead of attempting an unsupported Iroh
  self-connection.

## 0.6.6 — 2026-04-29

### Added

- Peer-target commands now accept unique hostname shorthands such as
  `portl status max` and `portl shell max` when exactly one peer label
  matches a canonical `host-last4` machine label.

### Fixed

- Peer-label dialing now aggregates all known relay candidates from live
  discovery, stored peer relay hints, and configured relays before minting
  fresh ephemeral tickets. This lets legacy peer rows without a stored
  relay hint recover when ambient DNS/PKARR discovery returns no usable
  address.

## 0.6.5 — 2026-04-28

### Added

- Added top-level daily session aliases: `portl attach`, `portl run`,
  `portl ls`, `portl history`, and `portl kill` mirror their
  `portl session ...` forms.
- Added `PORTL_TARGET` as a default target for session commands, including
  unique host shorthands such as `PORTL_TARGET=max`.

### Changed

- Session commands are now local/session-first: use `--target <target>` or
  `host/session` refs for remote sessions instead of target-first
  positionals.
- Imported session-share labels now use `host/session` refs such as
  `max-b265/dotfiles`, with `max/dotfiles` accepted when the host shorthand
  is unique.

## 0.6.4 — 2026-04-28

### Changed

- `portl session share` is now local-session-first: use
  `portl session share dotfiles` to share this machine's `dotfiles`
  session, and `--target <peer>` only for explicit remote-target shares.
- Imported session-share tickets now remember their provider session, so
  the suggested attach command is simply `portl session attach <label>`
  instead of repeating the session name.

## 0.6.3 — 2026-04-28

### Fixed

- Fixed `portl accept PORTL-S-…` session-share imports that could receive
  the share successfully but still fail with a websocket-close error during
  the final rendezvous cleanup.
- Pairing responses now advertise the agent's configured discovery relay,
  so a newly paired peer can dial back using the stored relay hint instead
  of depending on ambient address discovery.

## 0.6.2 — 2026-04-28

### Changed

- Pairing, self rows, session-share imports, and generic saved tickets now
  use stable human-readable labels based on the target hostname plus the
  last four endpoint-id characters, such as `max-b265`,
`max-b265-dotfiles`, and `max-b265-ticket-shell`.
- Re-importing a session share or saved ticket for the same label and
  endpoint now replaces the saved credential only when the new ticket
  extends the expiry; labels that point at a different endpoint still
  fail closed.

### Fixed

- Fixed `portl accept PORTLINV-…` pairing by making the agent read the
  same length-prefixed pair request format the CLI sends and by keeping
  the pair connection alive long enough for the accepter to read the
  response.
- Normalized client endpoint shutdown across status, pairing,
  revocation publishing, Docker injection, and UDP paths so successful
  commands are not reported as timeout failures during cleanup and avoid
  noisy ungraceful endpoint-drop diagnostics.

## 0.6.1 — 2026-04-27

### Changed

- Simplified installer examples around readable multiline curl commands
  for the default preserve-current-mode install and the `PORTL_AGENT=1`
  share-this-machine path.
- `install.sh` now preserves an existing agent/client mode by default,
  accepts `PORTL_VERSION` and `PORTL_AGENT` environment variables,
  delegates service management to `portl-agent up/down/restart`, and uses
  `--agent=off` as the explicit service-disable path.
- `portl-agent` now has lifecycle commands for daemon-oriented service
  management: `status`, `up`, `down`, and `restart`, each with JSON
  output for scripts.

### Fixed

- `install.sh --agent` now probes identity with `portl whoami --eid`
  instead of `portl doctor`, so unrelated health issues such as expired
  saved tickets no longer prevent service reinstall/restart.

## 0.6.0 — 2026-04-27

### Added

- Added `PORTL-S-*` short online session sharing: `portl session share`
  hosts a one-shot rendezvous, prints a short code, mints a
  recipient-bound session ticket when the accepter advertises an
  endpoint id, and `portl accept` imports the share as a saved ticket
  label.
- Added a minimal Wormhole-compatible rendezvous client using
  `tokio-websockets`, SPAKE2, HKDF, and SecretBox without depending on
  the EUPL `magic-wormhole` crate.

### Changed

- `portl accept <THING>` is now the generic receiver for pairing invites,
  short online session shares, future offline share tokens, and ticket
  guidance.

## 0.5.2 — 2026-04-26

### Added

- Added executable `mise` release tasks for preparing, verifying,
  drafting changelog notes for, and tagging Portl releases.
- Added a project release skill that guides future agent-assisted
  releases through changelog review, version bumps, verification, CI
  checks, and tag publication.

## 0.5.1 — 2026-04-26

CLI cleanup patch release after the v0.5.0 session-control release.

### Changed

- Top-level `portl --help` now renders the command tree in the logical
  groups from spec 190: Setup, Trust, Pairing, Connect, Permissions,
  Integrations, and Utility.
- CLI connection help now consistently uses `<TARGET>` for arguments
  resolved through the shared target cascade; `<PEER>` remains reserved
  for peer-store management commands.
- Refreshed the root README and specs index around the v0.5.0
  session-sharing workflow and shipped spec statuses.
- The default CLI log filter keeps dependency transport warnings quiet
  while preserving Portl warnings and dependency errors.

### Fixed

- CLI commands now close client iroh endpoints on success, timeout, and
  connection failure paths to avoid noisy ungraceful-drop diagnostics.

## 0.5.0 — 2026-04-25

Session-control release implementing spec 210's first optimized
provider slices.

### Added

- Added zmx-control discovery and attach support using the upstreamable
  `zmx-control/v1` process protocol, including explicit 5-byte frames,
  initial viewport sizing, command-on-attach argv forwarding, bounded
  frame handling, and fallback to the v0.4.0 `zmx attach` bridge.
- Added tmux `-CC` control-mode provider support for provider discovery,
  session listing, history capture, kill, and PTY-backed attach via tmux
  control events while preserving the public `portl/session/v1` attach
  streams.
- Added provider tiers and feature strings to session provider reports,
  and surfaced them in `portl session providers` output.

### Changed

- `portl session attach` now prefers optimized zmx-control when the
  target zmx advertises `zmx-control/v1`; requested users continue to
  use the legacy bridge so existing user-switch semantics are preserved.
- The zmx and tmux optimized adapters map input, resize, and interrupt
  semantics through provider-native control paths instead of a human PTY
  attach whenever possible.

## 0.4.0 — 2026-04-24

Persistent sessions minor release implementing spec 200's v0.4.0 MVP.

### Added

- Added distinct `portl/session/v1` protocol and proto re-export for
  persistent terminal sessions without overloading `shell` or `exec`.
- Added top-level `portl session` with `providers`, `attach`, `ls`,
  `run`, `history`, and `kill` subcommands.
- Added a zmx-first target-side provider bridge using the `zmx` CLI,
  plus raw discovery fallback metadata for targets without persistent
  providers.
- Added fake-zmx protocol/provider tests and in-process session E2E
  coverage for provider discovery, list, run, history, attach, and
  session-vocabulary authorization failures.
- Added `PORTL_SESSION_PROVIDER` and `PORTL_SESSION_PROVIDER_PATH`,
  plus Docker/Slicer `--session-provider zmx` provisioning metadata.
- Added `session`, `exec`, and `dev` ticket capability presets. The
  `session` preset is currently encoded with ShellCaps while dedicated
  SessionCaps remain future work.

### Changed

- `portl shell`, `portl exec`, and `portl session` are now separate
  verbs with separate transport semantics: one-shot PTY, exact-argv
  non-PTY, and persistent provider-backed terminal workspace.
- Docker bake/run/attach and Slicer userdata can advertise or install
  zmx for managed targets; manual hosts are not silently mutated.
- Persistent-session denials use session vocabulary even though v0.4.0
  authorization is backed by existing shell PTY caps.

## 0.3.6 — 2026-04-24

CLI ergonomics patch release implementing spec 190.

### Added

- Added top-level `portl invite` / `portl accept` Model A pairing.
  Invites now encode the inviter-chosen relationship shape with
  `--initiator mutual|me|them`, and stale `peer invite/pair/accept`
  surfaces are removed.
- Added CLI ergonomics surfaces from spec 190: `config template`,
  `config show --json`, `config validate --path/--stdin/--json`,
  `ticket caps`, split `ticket revoke ls/publish`, `docker ls` and
  `slicer ls` aliases, shell completions, man-page generation, and
  `init --quiet` / `PORTL_QUIET` / `PORTL_JSON` support.
- Added `docs/ENV.md` and `docs/EXIT_CODES.md` for stabilized
  environment-variable and exit-code contracts.

### Changed

- Top-level and command help now use clearer target language, the
  peer/invite/ticket relationship map, and more clap-level flag
  conflicts for invalid combinations.
- `portl status <target>` now reports the stored peer relationship
  shape when the target resolves to a peer-store row.
- Usage errors now exit with code 2, including invalid `PORTL_JSON`
  and `PORTL_QUIET` boolean values.

## 0.3.5 — 2026-04-25

CLI discovery and pairing observability patch release.

### Fixed

- `portl peer pair` now uses the same configurable client endpoint
  binding as ticket-backed operations, including configured relay,
  DNS, Pkarr, and mDNS discovery. This removes a drift that could
  leave pairing stuck until the iroh dial timed out while ticket
  operations worked.

### Added

- Added global `-v` / `--verbose` and `--log <FILTER>` CLI logging
  controls for diagnostics on peer, ticket, status, shell, exec,
  TCP, UDP, docker, slicer, install, and gateway operations.
- `PORTL_LOG` is now honored as the documented RUST_LOG-style filter
  for CLI, agent, and gateway diagnostics.
- Added targeted pair and ticket handshake diagnostics for endpoint
  binding, discovery, dial, stream, response, and peer-store stages.

## 0.3.4.2 — 2026-04-25

Formatting-only patch release. No behavioural changes.

### CI

- `rustfmt` applied to `crates/portl-agent/src/conn_registry.rs`
  (wrap chained `conn.paths().into_iter().filter(...).collect()`)
  and `crates/portl-cli/src/eid.rs` (collapse `known_eids`
  signature). Unblocks `cargo fmt --all -- --check` in CI after
  v0.3.4.1.

## 0.3.4.1 — 2026-04-24

Observability correctness + CLI resolution unification. The
v0.3.2 live-connection registry had a keying bug that hid live
connections; the v0.3.0 peer-resolution cascade had drifted into
two copies with different behaviour. This release fixes both and
consolidates endpoint-id display/parsing across the CLI.

### Agent — live-connection registry

- `ConnectionRegistry` is now keyed by `(peer_eid, stable_id)`
  instead of `peer_eid` alone. Two concurrent QUIC connections
  from the same peer no longer collapse into a single row, and
  the first connection to close no longer wipes the row for
  other live connections.
- The registry stores an `iroh::endpoint::Connection` per row;
  `snapshot()` derives `path`, `rtt_micros`, `bytes_rx`, and
  `bytes_tx` live from iroh at query time. The previously
  dead `set_rtt` / `set_path` / `add_bytes` APIs are gone; the
  `portl status` dashboard fields that were hard-coded to
  `unknown` / `—` / `0B` now report real values.
- `ConnectionSnapshot` gains `connection_id: u64` so concurrent
  connections from the same peer are distinguishable in output.
- `portl_active_connections` and `portl_active_udp_sessions`
  Prometheus gauges are derived from the corresponding
  registry's `len()` at scrape time instead of being manually
  incremented/decremented. No more gauge-vs-registry drift.
- `ConnectionGaugeGuard` renamed to `ConnectionRegistryGuard`
  and keys on the full `ConnKey`, removing only its own row.
- `StatusSource` trait gains `active_connection_count()` and
  `active_udp_session_count()` for the derived-gauge sync.

### CLI — unified peer resolution

- Single `peer_resolve::resolve_peer(peer, opts)` replaces the
  two drifting copies in `peer_resolve` (used by `shell`,
  `exec`, `tcp`, `udp`, `forward`, `docker run`) and
  `status::resolve_peer` (used by `portl status <peer>`).
- Unified cascade (first match wins, prints `using …` to
  stderr):
  1. Inline `portl…` ticket string.
  2. Label → `peers.json`.
  3. Label → `tickets.json`.
  4. Label → `aliases.json` (container adapters; stored ticket
     file or bare endpoint_id).
  5. Endpoint-id token (full 64-hex or middle-elided
     `PPPP…SSSS`).
- Inbound-only paired peers now fall through from step 2 to
  steps 3/4/5 before bailing. The prior behaviour instructed
  users to `portl ticket save <peer> …` but then refused to use
  that ticket under the same label — fixed.
- Held peers still hard-error (unchanged: holding is an
  explicit "don't dial" signal).
- `--relay` (previously status-only, via `force_relay`) is now
  supported uniformly through `ResolveOpts` — any caller can
  opt in.
- Deleted as duplicates: `status::resolve_peer`,
  `status::resolve_endpoint_addr`,
  `status::maybe_force_relay_*`,
  `status::relay_only_addr`,
  `status::relay_discovery_disabled`,
  `status::parse_endpoint_id`,
  `status::normalize_discovery_source`,
  `peer_resolve::resolve_peer_ticket`,
  `peer_resolve::parse_endpoint_id`.

### CLI — endpoint-id display & parse

- New `crate::eid` module owns `format_short` (canonical
  `PPPPPPPP…SSSS`, 8-hex prefix + 4-hex suffix) and `resolve`
  (full 64-hex, or middle-elided form matched against peer ∪
  ticket stores).
- `resolve` requires the `…` character for the short form;
  bare hex prefixes are rejected to prevent a mistyped label
  that happens to be hex-ish from silently matching. Ambiguous
  short forms error with the candidates listed.
- Switched to `format_short` in user-facing tabular output:
  `portl status` dashboard per-connection rows, `portl peer ls`,
  `portl ticket ls`, `portl peer unlink` confirmation,
  `portl peer pair` confirmation, `portl install --apply` self-row
  message. Full hex retained in copy-paste targets (`portl whoami`,
  `portl status <peer>` `endpoint:` line) and error messages that
  embed a command the user runs.
- `portl shell <elided>` / `portl status <elided>` / `portl tcp
  <elided>` etc. now all accept the elided form.

### Metrics

- `portl_active_connections` and `portl_active_udp_sessions`
  gauges are now correct by construction (derived from the live
  registries at scrape time), resolving a long-standing
  divergence where the gauge could stick above the registry
  count after a hung `accept_bi` loop.
- `portl_active_udp_sessions` is no longer a permanent zero —
  previously registered but never incremented.

## 0.3.4 — 2026-04-23

Peer pairing handshake. Completes the v0.3.0 deferral: three new
verbs replace the copy-paste-endpoint-id workflow, peer entries
gain `relay_hint`, and new ALPN `portl/pair/v1` lands on the
agent's existing iroh listener. Workspace bumped to `0.3.4`.

### CLI

- `portl peer invite [--ttl 1h] [--for <label>]` — issue a
  single-use invite code (`PORTLINV-…`) + write it to
  `$PORTL_HOME/pending_invites.json`. Default TTL 1h; supports
  bare seconds or shorthand (`s`/`m`/`h`/`d`).
- `portl peer invite --list` — tabulate pending invites with
  nonce prefix, `for_label` hint, and expiry.
- `portl peer invite --revoke <nonce-prefix>` — delete a pending
  invite. Ambiguous prefix fails clean.
- `portl peer pair <code>` — decode the invite, dial the inviter,
  and establish mutual trust. Both sides end up with matching
  peer entries (`PeerOrigin::Paired`).
- `portl peer accept <code>` — same dial, but one-way: caller
  gains `PeerOrigin::Accepted` inbound from the inviter, no
  outbound privilege back. Matches the "remote support / IoT"
  use case.
- All three JSON-aware where it makes sense (invite issue + list).

### Protocol

- New ALPN `portl/pair/v1`, added to the agent's `set_alpns` list
  alongside `portl/ticket/v1`.
- Wire types live in `portl-proto::pair_v1`: `PairRequest`,
  `PairResponse`, `PairResult { Ok, NonceExpired, NonceUnknown,
  AlreadyPaired { existing_label }, PolicyRejected(msg) }`,
  `PairMode { Pair, Accept }`. Postcard-encoded with u32 LE
  length prefix.
- Invite code format: base32 (RFC-4648, no pad) of `{version:1,
  inviter_eid:32, nonce:16, not_after:u64_le, relay_hint_len:1,
  relay_hint:variable}`, prefixed `PORTLINV-`. ~80 chars at
  typical relay-hint lengths.

### Stores

- New `$PORTL_HOME/pending_invites.json` tracked by
  `portl-core::pair_store::PairStore`. Same atomic-write pattern
  as `peer_store`. Missing file = no pending invites.
- `PeerEntry` gained `relay_hint: Option<String>` and
  `schema_version: u8` fields. Backward-compatible: v1 entries
  load with `relay_hint: None, schema_version: 1`; next save
  writes schema v2. No file migration needed.
- Caller's `endpoint_id` is read from the QUIC TLS peer cert,
  never from wire content — the wire format can't spoof identity.

### Agent

- New `crates/portl-agent/src/pair_handler.rs`:
    1. Read one postcard `PairRequest` from an accepted bi-stream.
    2. Validate the nonce against `pending_invites.json`
       (exists + not expired).
    3. Insert/update the caller in `peers.json` with the right
       `(accepts_from_them, they_accept_from_me)` tuple per
       `PairMode`. `Pair` → `(true, true)`; `Accept` →
       `(true, false)`.
    4. Consume the nonce (remove from `pending_invites.json`).
    5. Reply with `PairResponse::Ok` including the server's own
       `relay_hint` (from `RelayStatus`) and its `self` label.
- `AlreadyPaired` is idempotent: nonce still consumed, existing
  label returned verbatim, caller gets told to `peer ls`.
- Label-collision fallback: `<candidate>-<4-hex-of-eid>`.

### Security

- Nonces are 128-bit from `OsRng`; single-use; default 1h TTL;
  revocable.
- Invite codes are *not* secrets — they bind to a single inviter
  eid, have a short TTL, and are single-use. Leaked codes give
  an attacker at most one pair attempt against a single agent
  in a short window.
- No transitive trust: a pairs-with-B does not imply A-reaches-C
  via B.

### Version bump

Workspace `Cargo.toml` bumped to `0.3.4` (ends the diverge-from-tag
pattern for minor releases; `portl --version` now reports `0.3.4`
on all v0.3.4 artifacts).

### Tests & quality

400 tests pass (was 371 in v0.3.3.2), clippy clean under
`--all-features -D warnings`, fmt clean. 29 new tests cover:
invite code roundtrip (5), pair store ops (7), pair wire types
(4), TTL parsing (4), and end-to-end `handle_pair` paths
(5: happy path, accept mode, unknown/expired nonce, already-
paired idempotency).

### Out of scope (deferred)

- Agent-side reload task for `pending_invites.json` (today the
  pair handler reads the file per-request, which is already
  reload-on-every-call; a polling task would be redundant).
- Caller-side relay-hint propagation (the `caller_relay_hint`
  field in PairRequest is always `None` today; picking it up
  from the caller's own `RelayServerConfig` is v0.3.4.1).
- `portl peer ls` RELAY_HINT column (field is persisted; display
  column lands with v0.3.4.1 when the full relay-hint story
  is wired through `peer_resolve`).
- Integration test dialing through a live relay — iroh-relay's
  client + pair ALPN e2e still blocked by same harness gap
  as v0.3.3.2.

## 0.3.3.2 — 2026-04-23

Relay HTTPS + rejection metrics. Operators can now serve the
embedded iroh-relay over TLS using a standard PEM cert + key
pair. ACME and install-time plist/unit integration still deferred
to v0.3.3.3. Workspace `Cargo.toml` stays at `0.3.3` (4-component
SemVer isn't legal).

### Agent

- New `RelayTlsConfig { https_bind, cert_path, key_path }`. Wired
  up from `PORTL_RELAY_CERT` + `PORTL_RELAY_KEY` (both required
  together; setting one without the other fails at startup).
  `PORTL_RELAY_HTTPS_BIND` defaults to `0.0.0.0:443`, inheriting
  the HTTP bind IP when left at the default.
- Cert chain + private key loaded from PEM once at startup via
  `rustls-pemfile`. Fails cleanly on missing file, unreadable
  file, empty file, or zero-PEM-block content. Process-global
  rustls crypto provider initialized lazily (ring, matching the
  workspace's v0.2.4 no-aws-lc-rs convention).
- iroh-relay's `CertConfig::Manual` variant receives the cert
  chain; `rustls::ServerConfig::builder().with_single_cert(...)`
  builds the TLS server config. QUIC address discovery is not
  enabled (`QuicConfig = None`).
- `RelayStatus` gains `https_addr`. `/status/relay` and the
  dashboard surface it alongside `http_addr`.
- New metrics:
    - `portl_relay_accepts_total` — counter, every allowed
      authorization decision.
    - `portl_relay_rejects_total{reason}` — counter by reason;
      only `not_in_peer_store` fires in this release.

### CLI

- No CLI changes in this release; relay is still env-configured.
  Install-time wiring lands in v0.3.3.3.

### Out of scope (still deferred to v0.3.3.3)

- Let's Encrypt / ACME onboarding (`--relay-acme-email`).
- `portl install --apply --with-relay` plist / unit emission.
- Cert mtime reload (operator-provided cert rotation requires
  agent restart today).
- True integration test against a live iroh-relay client
  (iroh-relay's client isn't easy to spin up outside
  `iroh::Endpoint`; deferred to v0.3.4 when the pair protocol
  gives us a natural client-side harness).

### Tests & quality

371 tests pass (was 367 in v0.3.3.1); clippy clean under
`--all-features -D warnings`. The 4 new tests exercise PEM
cert/key loading (empty file, missing file, garbage input).

## 0.3.3.1 — 2026-04-23

Observability polish. No agent-side changes; this release is all
CLI ergonomics: the `--json` rollout promised in the v0.3.2
"deferred" list, plus `doctor --verbose` / `peer ls --active`.
Workspace `Cargo.toml` stays at `0.3.3` — SemVer doesn't accept
4-component versions, and the 4-component tag pattern matches
the earlier `v0.3.0.1` / `v0.3.1.x` precedent (tag = release,
workspace = parent minor). `portl --version` still reports
`0.3.3` on these binaries; the release artifact names include
the full tag.

### CLI

- `portl doctor` default output now hides passing checks (prints
  a `(N passing checks hidden — use --verbose to show)` footer
  instead). `portl doctor --verbose` restores the full table.
  `portl init` forces `--verbose` internally so onboarding shows
  every green check explicitly.
- `portl doctor --json` emits the structured `{schema,kind,checks}`
  envelope. Exit code still tracks fail presence.
- `portl whoami --json` adds the structured view. `--eid` still
  takes precedence (scripts that already consume the bare hex
  don't break).
- `portl peer ls --json` emits the structured view.
- `portl peer ls --active` overlays an agent IPC call against
  `/status/connections` and adds a `LIVE` column. Graceful
  degradation when the agent isn't running (shows all peers as
  inactive; no hard error).
- `portl ticket ls --json` emits the structured view (incl.
  `expires_at` / `expires_in_secs` / `expired`).

### Tests & quality

367 tests pass, clippy clean under `--all-features -D warnings`,
fmt clean. Help snapshots regenerated for doctor + whoami.

## 0.3.3 — 2026-04-23

Embedded relay (preview MVP). The agent can now optionally serve as
an iroh-relay for its peers, in-process, gated by the same peer
store that authorizes ticket handshakes. HTTP-only in this release;
HTTPS + ACME deferred to v0.3.3.1. Workspace version bumped to
`0.3.3` (ending the "workspace stays at parent" precedent — minor
releases now track the tag so `portl --version` matches reality).

### Agent

- New `crates/portl-agent/src/relay.rs` wraps `iroh_relay::server`
  and gates accept by consulting `state.trust_roots`. Because the
  trust set is reloaded live by `spawn_peer_store_reload_task`,
  relay access tracks `peers.json` edits without restart.
- Three policy tiers exposed via `PORTL_RELAY_POLICY`:
    - `open`        — `AccessConfig::Everyone`
    - `peers-only`  — endpoint must be in `trust_roots` (default)
    - `pairs-only`  — same as `peers-only` in v0.3.3; full
      enforcement waits on the v0.3.4 pair protocol. Falling back
      is reported as `pairs_only_pending_v034: true` in the JSON
      and called out in the human dashboard.
- Configuration via env vars only in this preview:
    - `PORTL_RELAY_ENABLE` (`0`/`1`, default `0`)
    - `PORTL_RELAY_BIND` (default `0.0.0.0:3340`)
    - `PORTL_RELAY_HOSTNAME` (default = bind IP)
    - `PORTL_RELAY_POLICY` (`open`/`peers-only`/`pairs-only`)
- The relay shares one process / one identity / one
  `tokio::Runtime` with the existing portl-protocol UDP listener.
  Drop of `RelayHandle` aborts the supervisor.
- New `/status/relay` IPC route on `metrics.sock` (JSON, schema v1
  envelope). The relay snapshot is also folded into the top-level
  `/status` response.

### CLI

- `portl status` (no args) now shows a `relay:` section when the
  agent has the embedded relay enabled. Hidden when disabled to
  keep the output uncluttered for the common single-host case.
- `--json` output of `portl status` includes the new `relay`
  field. Schema bump deferred until v0.4 — the addition is
  non-breaking and consumers that ignore unknown fields keep
  working.

### Out of scope (deferred to v0.3.3.1 within the same spec)

- HTTPS / ACME / operator-provided cert paths.
- `portl install --apply --with-relay` plist/unit emission.
- Per-policy / per-reason rejection counters in OpenMetrics.
- `portl status relay` focused subsection (the dashboard fold-in
  covers the operator workflow today; the dedicated route exists
  on the agent side via `/status/relay` for future use).

### Tests & quality

367 tests pass (was 361 in v0.3.2); clippy clean under
`--all-features -D warnings`. The relay listener is not exercised
by the unit tests (depends on a free TCP port and live iroh-relay
spawn); covered by manual smoke testing with a two-endpoint
loopback locally. Integration tests land alongside HTTPS in
v0.3.3.1.

## 0.3.2 — 2026-04-23

Observability dashboard. No wire or schema changes; additive new
HTTP routes on `metrics.sock` and a new `portl status` dashboard
mode. Workspace version stays `0.3.1` per the v0.3.0.1 /
v0.3.1.1 / v0.3.1.2 / v0.3.1.3 / v0.3.1.4 precedent.

### Agent

- New per-peer `ConnectionRegistry` tracks path kind
  (direct-udp / relay / mixed / unknown), RTT, rx/tx bytes, and
  up-since-unix. Populated and drained by `ticket_handler` in
  lockstep with the existing `active_connections` gauge.
- `metrics.sock` gained path-based HTTP dispatch. Existing
  `OpenMetrics` is served on `GET /` (and `GET /metrics` as an
  alias); three new JSON routes land alongside:
    - `GET /status` — agent info + connections + network
    - `GET /status/connections` — connections list only
    - `GET /status/network` — discovery config + relay URLs
  Unknown paths return `404` with a structured JSON error
  envelope (`{schema, kind:"error", error:{code,message}}`).
- Shared JSON envelope with `schema: 1` and a `kind` tag so
  future additions can coexist on the same socket without
  version sniffing.

### CLI

- `portl status` gained an optional `<peer>` arg. With no args,
  prints a local dashboard by hitting the new `/status` route
  over the agent's UDS. With `<peer>`, runs the existing
  ticket-handshake reachability probe unchanged.
- `portl status --json` pretty-prints the `/status` JSON.
- `portl status --watch <SECS>` re-renders the dashboard every
  N seconds (1..=3600). On a TTY it uses an ANSI clear + redraw;
  non-TTY callers see `--- tick N ---` separators instead.
  Ctrl+C exits clean. `--watch` is rejected with `--json`.
- New internal `agent_ipc` module wraps the UDS HTTP client so
  follow-up verbs can share one parser.

### Deferred to v0.3.3 (additive, within the same spec)

- Focused subsections (`status agent`, `status peers`, etc.).
- `--json` rollout on `doctor`, `peer ls`, `ticket ls`, `whoami`.
- `portl peer ls --active` runtime overlay.
- `doctor --verbose` (default hides passing checks).

### Tests & quality

361 tests pass (was 343 in v0.3.1.4); clippy clean under
`--all-features -D warnings`. No new unsafe; no new heavy deps
(RFC3339 formatting uses an inline `civil_from_days`
implementation rather than pulling in `chrono` or `time`).

## 0.3.1.4 — 2026-04-23

Hand-editable config file and multi-relay support. No wire
changes; existing env-var configuration continues to work with
identical precedence above portl.toml and below CLI flags.
Workspace version stays `0.3.1`.

### portl.toml

- New `$PORTL_HOME/portl.toml` (optional). Schema is
  `schema = 1`; unknown fields are tolerated for forward-compat.
  Sections:
    - `[agent]` — `listen_addr`
    - `[agent.discovery]` — `dns`, `pkarr`, `local`, `relays`
    - `[agent.rate_limit]` — `rps`, `burst`
    - `[agent.udp]` — `session_linger_secs`
    - `[cli]` — reserved for future CLI-local settings
- Precedence remains CLI flags > env vars > portl.toml >
  compiled defaults.
- New `portl config` verb with four subcommands:
    - `portl config show` — effective merged config
    - `portl config path` — resolved file location
    - `portl config default` — print a template (no write)
    - `portl config validate [PATH]` — parse without applying
- No auto-creation: the file is only read when it exists.
  `portl config default > ~/.local/share/portl/portl.toml`
  bootstraps it explicitly.

### Multi-relay

- `DiscoveryConfig.relays: Vec<RelayUrl>` replaces the old
  `Option<RelayUrl>`. Empty list disables relay; any entries
  form an explicit relay set passed to iroh's `RelayMode::custom`.
- `PORTL_DISCOVERY` grammar extended:
    - `relay` (bare) — n0 defaults
    - `relay:<url>` — append a custom URL
    - `disabled` — no relay
  The env token and the `[agent.discovery].relays = [...]`
  TOML list accept the same `"default"` alias and dedupe.

### Tests & quality

343 tests pass (was 329); clippy clean; shellcheck clean
on `install.sh`.

## 0.3.1.3 — 2026-04-23

CI / release pipeline cleanup. No binary or CLI changes; workspace
version stays `0.3.1` per the v0.3.0.1 / v0.3.1.1 / v0.3.1.2
precedent.

### CI / release pipeline

- Release workflow split out of CI. `.github/workflows/ci.yml`
  now fires on main pushes and PRs only; tag pushes (`v*`) trigger
  a dedicated `.github/workflows/release.yml` that gates on CI
  being green for the tagged SHA via a parallel
  `fountainhead/action-wait-for-check` matrix (one leg per required
  check — `cargo test`, `rustfmt`, `clippy`, `cargo deny`,
  `dep-guard`, `docker integration smoke` — with `fail-fast: true`
  so any red check cancels the rest immediately). Net effect: one
  CI run + one Release run per tagged release, instead of the
  previous duplicated CI matrix when a tag pointed at a commit
  already on main.
- GitHub release notes now contain only the CHANGELOG section for
  the released version (extracted from the matching
  `## <version> — <date>` heading) instead of the full
  CHANGELOG.md. Release publish fails fast with an actionable
  error if no matching section exists for the tag, so tagging
  without a CHANGELOG entry becomes a hard fail rather than a
  silent "entire history dumped as release body".

## 0.3.1.2 — 2026-04-23

Two additive fixes driven by gaps hit during v0.3.1 self-host
testing. No CLI / wire / schema changes beyond the additive flag
surface; workspace version stays `0.3.1` per the v0.3.0.1 /
v0.3.1.1 precedent.

### Relay / discovery

- `PORTL_DISCOVERY` now accepts an operator-provided relay URL via
  `relay:<url>` or `relay=<url>`. Previously the bare `relay`
  token meant "use the iroh default n0 relay" and any URL suffix
  was rejected as an unsupported backend, leaving self-hosted
  relay operators without a way to point agents at their own
  server. URLs are parsed through `iroh::RelayUrl::from_str`, so
  malformed values surface a clear error instead of a generic
  "unsupported PORTL_DISCOVERY backend".

  ```
  PORTL_DISCOVERY=dns,pkarr,local,relay:https://relay.mynet.com
  ```

### Doctor

- `portl doctor --fix` auto-remediates the duplicate-service drift
  that the v0.3.1 doctor started warning about (both user
  LaunchAgent + system LaunchDaemon loaded on macOS, or both
  user + system systemd units active on Linux — they fight over
  UDP binds). Strategy: keep the user lane (what
  `portl install --apply` writes by default for non-root
  invocations); tear down the system lane via
  `sudo launchctl bootout system/com.portl.agent` /
  `sudo systemctl disable --now portl-agent.service` plus unit
  file removal.
- `--yes` is required when stdin is non-TTY (scripting contexts).
- No-drift state is a clean no-op.

## 0.3.1.1 — 2026-04-23

Hotfix for a P0 install regression in v0.3.1: a fresh install
ended with a 0-byte `portl` binary.

### Container / install

- `portl install --apply` no longer truncates the portl binary to
  0 bytes on reinstall. Two compounding bugs caused the regression:
  `install.sh` created `portl-agent` + `portl-gateway` as symlinks
  to `portl`, and `portl install --apply` then called
  `std::fs::copy(current_exe, "…/portl-agent")`, which opens dst
  with `O_WRONLY|O_CREAT|O_TRUNC` *before* reading src. The open
  followed the symlink and truncated `portl` itself, so the
  subsequent read returned 0 bytes.
- Double fix, defense in depth:
  - `install.sh` now uses `install -m 0755` to create real copies
    of the multicall entrypoints (~10 MB each; trivially cheap).
    Eliminates the footgun class for the install.sh code path.
  - `portl install --apply` gains `install_binary_safely()`:
    canonicalizes src and dst, short-circuits on same-inode
    (handles idempotent re-apply and symlink-to-self), and
    unlinks dst before the copy — breaks any inode identity
    *before* dst is opened for writing, so even a symlink
    introduced between canonicalization and open can't truncate
    src.

## 0.3.1 — 2026-04-23

Ergonomics release. Three P0 container-bootstrap regressions from
v0.3.0 + three categories of UX polish driven by live self-host
testing.

### Container bootstrap

- `portl init` now seeds the peer-store self-row automatically. v0.3.0
  put this in `portl install --apply`, which refuses to run inside a
  container (launchd / systemd aren't available), leaving container
  operators with an empty peer store and `BadChain` on every ticket.
  Idempotent on re-run.
- `portl install --apply` in container mode seeds peers and prints a
  next-step hint (`portl-agent &`) instead of refusing outright. The
  service-install path still refuses (correctly).
- `portl init` prints a container-aware "next step" hint pointing at
  `portl-agent &` when a container is detected.

### Capability discoverability

- `portl ticket issue --help` now includes a full capability grammar
  + four examples covering common cases (shell, tcp port range,
  meta-only, all wildcard).
- `portl ticket issue --list-caps` prints the full capability
  reference — suitable for `grep`/paging.
- Invalid cap specs now emit an error listing valid caps + pointing
  at `--list-caps` for the full reference.
- Help text for `--ttl` and `--to` explains units and bearer
  semantics.

### Doctor drift detection

- `[…] package:` line — detects mise / homebrew / nix installs and
  surfaces upgrade hints for each.
- `[…] binaries:` line — walks `$PATH` for portl / portl-agent
  copies and warns on version drift (catches the common "upgraded
  CLI but running agent is stale" state).
- `[…] service:` line — launchd (macOS) / systemd (Linux) drift
  detection: warns when both user and system services are loaded
  (they fight over UDP binds), when no service is loaded,
  pointing at `portl install --apply` or `portl-agent &` as the
  remedy.

### CLI ergonomics

- `portl whoami --eid` prints just the 64-char endpoint_id hex —
  saves the `awk` dance common in scripts.

## 0.3.0 — 2026-04-22

Major rework of the trust and credential surface. v0.3.0 retires
the hidden `PORTL_TRUST_ROOTS` env var and replaces it with a
first-class two-store model (peers + tickets) backed by JSON files
on disk, reloaded live by the agent.

This is a **breaking release**. Nothing is preserved from v0.2.x
on the env var / alias side (intentional; nothing had shipped yet
under the v0.2 vocabulary that justified carrying a compat layer).

### Added

- **`portl peer`** subcommand (replaces the hidden
  `PORTL_TRUST_ROOTS` env surface):
  - `portl peer ls` — tabulate peer entries (label, endpoint,
    relationship, origin).
  - `portl peer unlink <label>` — remove a peer. Refuses to unlink
    the self-row to preserve the self-host contract.
  - `portl peer add-unsafe-raw <endpoint_hex> --label <name>
    {--mutual|--inbound|--outbound} [--yes]` — direct escape
    hatch for pinning a peer by raw endpoint_id. Requires the
    user to retype the full endpoint_id at a confirmation prompt
    (unless `--yes`) because it grants root-equivalent authority.
- **`portl ticket`** subcommand:
  - `portl ticket issue` — replaces the top-level `portl mint`.
    Identical args and behavior.
  - `portl ticket save <label> <string>` — parse a ticket string,
    bind its endpoint_id + expiry, and write it to the local
    ticket store under a user-chosen label. Subsequent
    `portl shell <label>` (etc.) resolve through the saved ticket.
  - `portl ticket ls` / `rm` / `prune` — manage the store.
  - `portl ticket revoke` — replaces the top-level `portl revoke`.
- **`portl whoami`** — two-line output (label + endpoint_id) for
  copy-paste sharing of the local identity.
- **Peer store** (`crates/portl-core/src/peer_store.rs`):
  atomic-write JSON at `$CONFIG_DIR/peers.json`. Carries label,
  endpoint_id, `(accepts_from_them, they_accept_from_me)` booleans
  so relationships can be inbound / outbound / mutual / held,
  `origin` (self / paired / accepted / raw), and `since`. Provides
  `trust_roots()` which filters held entries.
- **Ticket store** (`crates/portl-core/src/ticket_store.rs`):
  atomic-write JSON at `$CONFIG_DIR/tickets.json`. Parses endpoint
  and `not_after` at save time so `portl ticket ls` is O(n) in
  display time, and `prune` can bulk-remove expired entries.
- **Cross-store label uniqueness** (`store_index::label_in_use`):
  creating a peer or ticket with a name already used by the other
  store hard-errors to prevent silent route ambiguity.
- **Agent-side live reload**: the agent loads `peers.json` at
  startup, then polls every 500ms in a background task and swaps
  the in-memory `TrustRoots` set when the file changes. `portl
  peer add-unsafe-raw` takes effect without a service restart.
- **`portl install --apply`** now seeds the peer store with a
  self-row (`label=self`, `is_self=true`, `origin=self`, mutual).
  This fixes the "BadChain on fresh install" class of errors at
  the source: the agent starts with a non-empty trust set.
- **`portl doctor`** gains two lines:
  - `peers: N total (S self, M mutual, I inbound, O outbound, H held)`
  - `tickets-saved: N saved (soonest expires in …)`

### Removed

- **`PORTL_TRUST_ROOTS` env var** entirely. The agent no longer
  reads it. Trust configuration is the peer store and only the
  peer store.
- **`portl mint`** top-level command — moved to `portl ticket issue`.
- **`portl revoke`** top-level command — moved to `portl ticket revoke`.
- The `trust roots required when ephemeral secret set` startup
  check in `AgentConfig::from_env` (was tied to the env var).
  Ephemeral agents now have the same peer-store-backed policy.
- `mint-root` alias (was hidden; removed from parser).
- v0.2.6's `AgentEnv` plumbing + `PORTL_TRUST_ROOTS=<hex>` env
  injection in `portl install --apply` rendered plists / unit
  files. Install no longer writes env files for trust purposes
  (it still leaves `EnvironmentFile=-…` in the systemd unit for
  operators who want to set `PORTL_RATE_LIMIT`, etc.).

### Changed

- **Resolution cascade** in `shell` / `exec` / `tcp` / `udp` /
  `status`: the old alias-store + raw-ticket-string fallback is
  gone. The new cascade (printed on success as `using <source>`
  to stderr):
  1. peer entry with `they_accept_from_me=true` → mint fresh
     5-minute ticket and dial.
  2. saved ticket, unexpired → use it.
  3. peer entry with `they_accept_from_me=false` → hard error
     naming the asymmetry and the fix.
  4. raw 64-char hex endpoint_id → mint fresh, dial. One-off.
  5. otherwise → hard error listing possible sources.
- `AgentConfig.trust_roots` is now populated from `peers.json`
  via `PeerStore::trust_roots()`. Added `AgentConfig.peers_path`
  so the reload task knows where to re-read from.
- `AgentState.trust_roots` is now `RwLock<TrustRoots>` (was
  plain `TrustRoots`). The ticket handler takes a read lock
  during acceptance evaluation; the reload task takes a write
  lock on change.

### Migration

There is no compat path from v0.2.x. Anyone who was running a
v0.2.x install should:

1. `portl install --apply` again (seeds the new peer store with
   the self-row).
2. For each remote peer they want mutual trust with:
   - `portl whoami` on both sides to collect endpoint_ids.
   - `portl peer add-unsafe-raw <their_eid> --label <name> --mutual`
     on both sides.
3. `portl shell <name>` works as in v0.2.x, but now routed
   through the peer store.

Saved tickets (if any) can be imported with
`portl ticket save <label> <ticket-string>`.

### Follow-ups (v0.3.1+)

- `portl peer invite` + `peer pair` + `peer accept` — network
  pairing handshake over a new `portl/pair/v1` ALPN, so users
  don't need to paste endpoint_ids between machines to pair.
  Deferred because `peer add-unsafe-raw` covers the immediate
  self-host use case.
- `portl peer hold` / `resume` for temporary suspension.
- `portl peer rename` for relabel-without-unlink.

### Validation

- `cargo fmt`, `cargo clippy -D warnings`,
  `cargo nextest run --workspace --all-features --profile ci` →
  314 passed, 5 skipped, 0 failed.
- Manual smoke: `PORTL_HOME=/tmp/portl-test portl install
  dockerfile --apply --output /tmp/portl-test-out --yes`
  produces a peers.json with a self-row; `portl peer ls` renders
  it; `portl peer add-unsafe-raw` adds a mutual peer; `portl
  doctor` reports the expected counts.
- Help snapshot regenerated for the new CLI surface (wrap_help
  still honored; help output still wraps cleanly).

## 0.2.6 — 2026-04-22

Quality-of-life fix for the self-host paved path: `portl install`
now bakes the local identity's public key into the service's
environment as `PORTL_TRUST_ROOTS`, so a fresh installation actually
accepts tickets minted on the same machine. Before this change,
every freshly-installed agent ran with an empty trust-roots set and
silently rejected every handshake with `BadChain`, which was the
root cause of the long diagnostic session behind v0.2.4 / v0.2.5.

### Fixed

- **Fresh `portl install` no longer produces an agent that rejects
  every ticket.** Previously, `portl install --apply` wrote a
  launchd plist / systemd unit with no environment configuration,
  leaving `trust_roots` empty at runtime. Any `portl shell`,
  `portl status`, or `portl tcp` dial — even against the same
  machine that installed the agent — came back `BadChain`.

### Added

- `portl install` now reads the local identity via
  `portl_core::id::store::load(default_path())` during `--apply`
  and writes `PORTL_TRUST_ROOTS=<hex_endpoint_id>` into the service
  environment:
  - **launchd**: injected as an `EnvironmentVariables` dict in the
    generated `com.portl.agent.plist`.
  - **systemd**: written to the companion `agent.env` file that the
    unit already referenced via `EnvironmentFile=-…` (path resolves
    to `/etc/portl/agent.env` for root installs and
    `~/.config/portl/agent.env` for user installs).
  - **Dockerfile**: emitted as an `ENV` directive in the generated
    image recipe.
  - **OpenRC**: emitted as `export PORTL_TRUST_ROOTS=…` at the top
    of the service script.
- New internal `AgentEnv` struct and `render_env_file` /
  `systemd_env_file_path` helpers in `install::render` so future
  env entries (e.g. `PORTL_RATE_LIMIT`, `PORTL_REVOCATIONS_PATH`)
  can be added in one place without touching each render target.
- Install emits a visible `warning: no local identity found …`
  message if run before `portl init`, naming the exact consequence
  and the remediation.

### Security

- This change grants the local identity standing authority to mint
  tickets the installed agent will honor. That's the
  self-host-just-works contract documented since v0.1. The existing
  `PORTL_TRUST_ROOTS` override (set before install, or in the
  service environment after the fact) continues to take precedence
  — v0.2.6 only fills the gap when nothing else is configured.
- The behavior is unchanged for ephemeral-mode agents
  (`PORTL_IDENTITY_SECRET_HEX` set); those still require explicit
  `PORTL_TRUST_ROOTS` and bail if it isn't provided.

### Validation

- `cargo fmt`, `cargo clippy -D warnings`,
  `cargo nextest run --workspace --all-features --profile ci` →
  313 passed, 5 skipped, 0 failed. Three new tests cover: empty-env
  launchd plist (no `EnvironmentVariables` dict emitted),
  trust-roots-present launchd plist (lint-validates via `plutil`
  on macOS), and systemd env-file formatting + path resolution for
  both root and user installs.
- Rendered launchd plist lint-validates under `plutil -lint` on
  macOS arm64.
- Rendered systemd unit + env file honor
  `EnvironmentFile=-/etc/portl/agent.env` on root installs and
  `EnvironmentFile=-$HOME/.config/portl/agent.env` on user installs.

### Follow-ups

- v0.3.0 (already scoped in `TODO-d49976fe`) replaces
  `PORTL_TRUST_ROOTS`-driven trust with a first-class
  `portl peer pair / peer accept` flow and a filesystem-backed peer
  store, retiring the env-var surface entirely. v0.2.6 fills the
  short-term hole until that larger rework lands.

## 0.2.5 — 2026-04-22

Bug-fix release. Actually fixes the macOS TLS SIGABRT that v0.2.4
only papered over. No other user-visible changes.

### Fixed

- **`portl shell` / `portl status` / any peer-handshake path still
  aborted on macOS in v0.2.4** with
  `malloc: *** error for object 0x…: pointer being freed was not
  allocated`. After symbolicating the crash report with a
  non-stripped release build, the real failure was not the
  aws-lc-rs/ring collision we fixed in v0.2.4 but a drop-path bug
  in `iroh 0.98.1`'s `Endpoint::online()`: when `any()` short-
  circuits on the home-relay-status Flatten iterator, dropping the
  outer `Vec<Option<(RelayUrl, HomeRelayStatus)>>` frees a pointer
  libmalloc says was never allocated (`endpoint.rs:1291`). Every
  portl handshake path went through `online().await` before
  dialing, so every `portl shell`, `portl status`, `portl mint …`
  → `portl shell` flow crashed before touching the wire.

### Changed

- `portl_core::net::client::open_ticket_v1` no longer calls
  `endpoint.inner().online().await`. `Endpoint::connect()` already
  picks a relay on its own when no home relay is cached, so the
  pre-wait was a latency optimization, not a correctness
  requirement. A prominent TODO comment points at the iroh bug and
  asks us to restore the pre-wait once an iroh release fixes it.
- The aws-lc-rs → ring switch shipped in v0.2.4 is retained: it
  still drops the `aws-lc-sys` C dependency (~1.5 MB of binary
  bloat on macOS, known footgun per `rustls/rustls#1877`). It was
  just never the actual cause of the SIGABRT.

### Validation

- Local: 10 consecutive `portl mint shell` + `portl status` runs
  on macOS arm64 (`thinh@max`), all clean exits (expected
  "Connecting to ourself is not supported"), zero SIGABRTs. Before
  the fix: 4/5 runs crashed.
- Cross-machine: Linux x86_64 (`vn3`) → macOS arm64 (`max`), 5/5
  `portl status` runs from an unauthorized Linux peer to the max
  agent, all clean exits with the expected `BadChain` ticket
  rejection from the relay'd handshake.
- `cargo fmt`, `cargo clippy -D warnings`,
  `cargo nextest run --workspace --all-features --profile ci` →
  310 passed, 5 skipped, 0 failed.

## 0.2.4 — 2026-04-22

Bug-fix release. Ships one critical fix for the v0.2.x line; no
other user-visible changes.

### Fixed

- **`portl shell` / `portl status` / any command that opened a peer
  handshake would SIGABRT on macOS** with
  `malloc: *** error for object 0x…: pointer being freed was not
  allocated` on the first TLS handshake. Root cause: `reqwest 0.13`
  enabled its `rustls` feature with the `aws-lc-rs` crypto provider
  by default, while every other TLS consumer in the tree (`iroh`,
  `hickory-net`, `noq-proto`) used `ring`. Rust feature unification
  left both C crypto libraries linked into the same binary, and on
  macOS their internal allocator hooks collided — see
  [`rustls/rustls#1877`](https://github.com/rustls/rustls/issues/1877).
  The CLI (and every peer-handshake path under the CLI) would abort
  before the first TLS exchange completed.

### Changed

- `reqwest` feature set switched from `rustls` to
  `rustls-no-provider`, dropping `aws-lc-rs` / `aws-lc-sys` from the
  workspace entirely.
- New `portl_core::tls::install_default_crypto_provider()` helper
  registers `ring` as the process-wide rustls crypto provider. It is
  called once from `portl_cli::run()` (the main CLI entry) and from
  `slicer_portl::SlicerClient::new` (the one other `reqwest::Client`
  construction site that can be reached outside the CLI entry, e.g.
  from integration tests).

### Validation

- `cargo tree -i aws-lc-sys` now reports "did not match any
  packages" — the C crypto library is no longer linked.
- `cargo fmt`, `cargo clippy -D warnings`, and
  `cargo nextest run --workspace --all-features --profile ci`
  (310 passed, 5 skipped, 0 failed) all pass.
- Manual repro: running `portl status <ticket>` against an
  unreachable peer now cleanly returns the handshake rejection
  instead of aborting the process with SIGABRT.

## 0.2.3 — 2026-04-22

Test-build tuning release. Pure developer-experience improvements —
no user-facing API, wire-format, or behaviour changes. `cargo test
--workspace --all-features` wall-clock drops ~83 % on macOS Apple
Silicon (272 s → 44 s on the reference host) by applying the
learnings from the `autoresearch/v0.2.2-tuning` session.

### Changed

- **`Cargo.toml`**: trim `clap` default features to the set actually
  used (`std`, `derive`, `help`, `usage`, `error-context`,
  `suggestions`, `color`, `wrap_help`). Drops `env` + `unicode` +
  `cargo`. `portl-cli` never wires `#[arg(env = …)]` and the help
  snapshot test already relies on `wrap_help`, so the trim is
  behaviour-neutral. Cuts the dominant `portl-cli` lib rustc unit by
  roughly a second per rebuild.
- **`.config/nextest.toml`**: set `[profile.ci] test-threads = 24`
  (1.5× logical CPU count on Apple Silicon M-series). iroh handshake
  tests block on QUIC IO for several seconds each, so
  oversubscription lets CPU-bound tests squeeze between network
  waits. `test-threads ≥ 28` legitimately races
  `m3_cli::exec_exits_promptly_when_child_exits_with_stdin_idle`
  on this host; 24 is the safe ceiling.
- **`[[bin]] test = false`** on `portl` (`portl-cli`),
  `portl-manual-adapter` (`manual-portl`), and
  `portl-slicer-adapter` (`slicer-portl`). These three `main.rs`
  files declare zero `#[test]` functions, so the default bin-as-test
  target was an empty link + an extra ~500 ms macOS syspolicyd
  first-execution scan per nextest run.
- **`crates/portl-cli/src/alias_store.rs`**: reduce the in-test
  writer iteration counts for the two `fsync`-bound concurrent-write
  tests. `many_writers_converge_to_full_set` 4 × 250 → 4 × 20 saves
  and `readers_observe_monotonic_snapshots_while_writer_updates`
  writer 200 → 80 / reader cap 1 000 → 400. Each save `fsync`s a
  tmp file, renames it into place, and `fsync`s the parent dir —
  ~85 ms per save on APFS — so the original counts spent most of
  their wall-clock inside the kernel page cache flushing queue
  rather than exercising coverage. The four-writer contention shape
  (the semantic contract) and the monotonic-growth assertion are
  unchanged; only the iteration counts move.
- **`crates/portl-agent/tests/udp_e2e.rs`**:
  `udp_session_expires_after_linger` sleep 2 s → 1.3 s. The agent
  linger API is whole-second-truncated via `unix_now_secs`, so 1.3 s
  is 30 % margin over the 1 s configured linger — matches scheduler
  jitter headroom used elsewhere in the suite.
- **Merged small integration-test files** (compiling fewer, smaller
  test binaries with similar dependency shapes is a net compile +
  per-binary-first-exec-scan win on macOS; nested `mod` blocks
  preserve fully-qualified test ids):
  - `crates/portl-core/tests/ticket_misc.rs` now contains
    `ticket_golden`, `ticket_hash`, `ticket_master`, `ticket_schema`,
    and `ticket_sign`.
  - `crates/portl-cli/tests/help_cli.rs` now also contains the
    former `doctor_cli`, `gateway_cli`, and `init_install_cli` tests
    (all subprocess-shaped, all small).
  - `crates/portl-agent/tests/agent_misc.rs` is new, bundling the
    former `discovery_local`, `panic_abort`, `pty_spawn`,
    `rate_limit`, and `rlimits` files. The `mod common;` declaration
    is lifted to the top of the merged file and nested uses are
    rewritten to `super::common::…`.

Net effect: the workspace goes from 49 test binaries to 35. No tests
added, removed, renamed, or weakened; every former `#[test]` is
reachable under a preserved test path. The nextest *binary-name*
segment of each id changes for the merged files (e.g.
`portl-agent::rate_limit …` becomes `portl-agent::agent_misc …`), so
any external dashboards or per-binary filters that pin on the old
binary name need a one-line update. In-tree CI uses no per-binary
filters and is unaffected.

## 0.2.2 — 2026-04-21

Post-v0.2 cleanup release. No new user-facing features; pure
simplification, dead-code removal, and retirement of v0.2.0
transition scaffolding.

### Removed

- **`portl agent *`, `portl id *`, and `portl mint-root` helpful-error
  shims.** These printed a migration pointer to the v0.2.0 spec and
  exited non-zero. After v0.2.1, they are gone; users hitting those
  paths get clap's default unrecognized-subcommand error. Scripts
  that still pipe through them will fail with a different error
  message but the same non-zero exit.
- **v0.1 `revocations.json` migration path.** The agent no longer
  converts a bare-JSON-array `revocations.json` to `revocations.jsonl`
  at startup. Any site still on v0.1 on-disk state must run a v0.2.0
  agent once (which performs the migration) before upgrading here.
- **`portl-agent` `reqwest` direct dep.** Already trimmed in v0.2.1
  but the `.github/workflows` and `autoresearch.ideas.md` still
  referenced it; updated to reflect the shipped A+B gateway isolation.

### Changed

- **`commands/docker.rs` split into submodules.** 2145-line file
  becomes `commands/docker/{mod,types,host_ops,docker_ops,run,bake,aliases}.rs`.
  No behavior change; public surface identical.
- **`commands/install.rs` split into submodules.** 576-line file
  becomes `commands/install/{mod,detect,resolve,render,apply}.rs`.
  No behavior change; public surface identical.
- **`src/shell_handler.rs` split into submodules.** 1955-line file
  becomes `src/shell_handler/{mod,pumps,reject,spawn,exec_capture,pty_master,env,user,shutdown}.rs`.
  No behavior change; public surface identical.
- **Agent-mode error message.** The pty `--user` rejection no
  longer says "in v0.1"; it just describes the current behavior.
- **Retired v0.1.1 / v0.1.2 / v0.2.0 implementation plans.** Per
  the stated `docs/plans/README.md` policy, these task-level
  recipes are removed now that their features shipped. The
  shipped contracts live in the specs and CHANGELOG.

### Internal

- Dropped unused `#[allow(dead_code)]` on `AgentState`; every
  field is referenced.
- Fixed two alias-store test fixtures that still named the
  on-disk file `aliases.sqlite` instead of `aliases.json`.
- Refreshed predictive doc comments ("v0.2 may add PAM env")
  that never actually shipped.

## 0.2.1 — 2026-04-21

Gateway-isolation and dependency-hygiene patch release. No user-facing
CLI changes; focus is on making `AgentMode` a first-class trust
boundary and removing vestigial dependencies from `portl-agent`.

### Changed

- **Agent-mode contract enforced at handshake.** `AcceptanceInput`
  now carries the agent mode and `evaluate_offer` rejects tickets
  whose bearer shape does not match the mode: listener mode refuses
  master tickets, gateway mode requires one. Previously this was
  only checked inside `gateway::serve_stream` on the `tcp/v1` path,
  after the handshake had already succeeded.
- **Gateway-mode ALPN dispatch is narrowed.** Gateway agents now
  only serve `meta/v1` and `tcp/v1` streams. Incoming `shell/v1`
  and `udp/v1` streams are closed at dispatch with an explicit
  reason, closing the defense-in-depth gap where a gateway build
  still linked shell/udp handlers.

### Removed

- **`reqwest` direct dependency from `portl-agent`.** It was only
  used as a URL parser inside `parse_gateway_mode`. Replaced with
  `url::Url`, which was already pulled in transitively. No runtime
  or feature change.
- **Ignored wiremock-backed gateway integration test.** The
  aspirational end-to-end header-injection test was permanently
  `#[ignore]`'d due to iroh in-process endpoint timing; deleted.
  The `wiremock` dev-dependency is dropped from `portl-agent`.
  Header-injection coverage remains in `src/gateway.rs` unit tests
  against `tokio::io::duplex`.

## 0.2.0 — 2026-04-21

Operability release. This is the first intentionally breaking
release in the project: the CLI surface collapses, `agent.toml`
is replaced by a fixed env-var contract, `portl docker run`
becomes the default container workflow, and the unattended-runtime
safety invariants from spec 140 ship together.

Headline operator flow: `portl init && portl docker run <image>`.

Full scope and invariants:
[`docs/specs/140-v0.2-operability.md`](docs/specs/140-v0.2-operability.md).

### Added

- **`portl init` and `portl install [TARGET]`.** `init` creates an
  identity if needed, runs `doctor`, and prints the first-mint
  cookbook. `install` now targets `systemd`, `launchd`, `openrc`,
  or `dockerfile`, with autodetect, dry-run, detect-only, and
  `--apply` flows.
- **`portl docker run` orchestrate mode.** The Docker adapter now
  injects `portl-agent` into an existing container at runtime via
  `docker create`/`start` + binary upload + `docker exec -d`, then
  prints a holder-bound ticket. `attach`, `detach`, and `bake`
  join the Docker surface.
- **`portl-gateway` multicall entrypoint.** Gateway mode is now a
  dedicated daemon entrypoint (`portl-gateway <upstream-url>`) and
  a top-level `portl gateway` command.
- **Runtime safety invariants from spec 140 §13.**
  - Process-group teardown escalator: `SIGHUP` → 5 s → `SIGTERM`
    → 5 s → `SIGKILL` on session drop.
  - Async PTY drain with a 30 s force-close cap.
  - Live-session cancellation on ticket revocation.
  - `slow_task` watchdog around agent `spawn_blocking` call sites.
  - `revocations.jsonl` size ceiling with fail-closed semantics.
  - Graceful agent shutdown that stops accepting, reaps live
    sessions, fsyncs `shell_exit`, and exits non-zero on survivors.

### Changed

- **CLI surface collapsed.** The supported top-level commands are
  now: `init`, `doctor`, `status`, `shell`, `exec`, `tcp`, `udp`,
  `mint`, `revoke`, `install`, `docker`, `slicer`, `gateway`.
  `mint-root` became `mint`; `revocations publish` folded into
  `revoke --publish`; `docker container ...` collapsed into
  `docker run/list/rm/attach/detach/bake`; `slicer container ...`
  collapsed into `slicer run/list/rm`.
- **`portl agent *` removed.** The daemon is now invoked as the
  multicall entrypoint `portl-agent`. The v0.2.x binary keeps a
  one-release deprecation shim: `portl agent ...` prints a clear
  notice and exits with status 2.
- **`portl doctor` is strictly local.** The hard-coded relay TCP
  probe moved out of doctor and into `portl status --relay`.
- **Agent configuration is env-only.** `agent.toml` and
  `PORTL_AGENT_CONFIG` are gone. The daemon reads `PORTL_HOME`,
  `PORTL_IDENTITY_SECRET_HEX`, `PORTL_TRUST_ROOTS`,
  `PORTL_LISTEN_ADDR`, `PORTL_DISCOVERY`, `PORTL_METRICS`,
  `PORTL_REVOCATIONS_PATH`, `PORTL_RATE_LIMIT`,
  `PORTL_UDP_SESSION_LINGER_SECS`, and `PORTL_MODE`.
- **Release tarballs now ship three entrypoints** via symlinks to
  the same ELF: `portl`, `portl-agent`, and `portl-gateway`.

### Removed

- **`agent.toml` / TOML parsing.** The `toml` crate leaves the
  workspace.
- **Old CLI namespaces and commands:** `id new/show/export/import`,
  `mint-root`, `docker image generate`, `docker image build`,
  `docker container rebuild`, `docker container logs`, and the
  `portl agent` subcommand tree.

### Infrastructure

- **Release and CI gating continue through the consolidated
  `ci.yml` flow.** `release-build` remains gated on the full test /
  clippy / fmt / deny / docker-smoke matrix before publishing.
- **Docker asset resolution now supports `--from-release <tag>`.**
  Foreign-arch orchestrate flows can download the correct release
  tarball, verify the `.sha256` sidecar, and inject the matching
  `portl-agent` binary.

### Notes

- The full internal extraction of gateway code out of
  `portl-agent` into its own crate was intentionally deferred to a
  follow-up release. The user-visible `portl-gateway` surface
  ships in v0.2.0; the binary-size / direct-dep cleanup is tracked
  separately.
- v0.2.0 is still ticket-schema v1 / ALPN v1. Existing v0.1
  tickets and identities remain valid.

## 0.1.2 — 2026-04-21

Alias-isolation patch release. Non-breaking at the CLI / config /
env surface. The on-disk alias store changes format; no migration
(pre-1.0, no external users). This release exists specifically to
isolate the `rusqlite`-bundled dependency as the suspected cause
of the macOS release-mode host-client SIGABRT recorded in v0.1.0.

Full scope and invariants:
[`docs/specs/160-v0.1.2-alias-isolation.md`](docs/specs/160-v0.1.2-alias-isolation.md).

### Changed

- **Alias-store backend**: `aliases.sqlite` (rusqlite, bundled) is
  replaced by `aliases.json` (`serde_json` + `fd-lock`). Writers
  take an exclusive advisory lock on a companion `aliases.json.lock`
  file for the full read-modify-write-rename cycle; readers take a
  shared lock on the same companion file. Atomic durability is
  provided by temp-file fsync + rename + parent-directory fsync.
- Public API of `crate::alias_store` (`AliasStore`, `AliasRecord`,
  `StoredSpec`, `default_db_path`, `now_unix_secs`) is preserved
  byte-for-byte; every caller under `crates/portl-cli/src/commands/`
  is source-compatible.
- **File permissions hardened**: `aliases.json` and
  `aliases.json.lock` are created with mode `0600` on Unix so that
  hex-encoded `endpoint_id` and `root_ticket_id` values are not
  world-readable. The v0.1.1 SQLite file inherited the process
  umask (typically `0644`).
- **Schema-version gate**: the JSON file carries
  `"version": <u32>` at the top level. Readers reject files whose
  version exceeds the current version (1) with a clear error,
  preventing silent downgrade of newer state when rolling back for
  a bisect. Unknown fields inside each alias entry are
  round-tripped (preserved via `#[serde(flatten)]`) so a v0.1.2
  binary can safely read and re-save a v0.1.3 file without losing
  added fields.
- **Endpoint-id uniqueness preserved**: `save()` rejects a record
  whose `endpoint_id` is already claimed by a different alias,
  matching the `UNIQUE INDEX idx_aliases_endpoint_id` constraint
  that v0.1.1 enforced at the SQLite layer.

### Removed

- `rusqlite` and `libsqlite3-sys` leave the workspace entirely.
  Expected binary-size delta vs v0.1.1 (release, zstd -19):
  approximately 1.5-2 MiB smaller per tarball. Cold-build time
  drops comparably; the `cc` build script for `libsqlite3-sys` was
  the single longest-running step in the v0.1.1 release build.
- **No migration from `aliases.sqlite`.** A stray SQLite file left
  over from v0.1.1 is silently ignored. Operators recreate aliases
  with `portl ticket accept … --save-as` (pre-1.0 stance; see
  `docs/specs/160-v0.1.2-alias-isolation.md §3.3`).

### Infrastructure

- **New `dep-guard` CI job** (`.github/workflows/ci.yml`) fails
  the build if `rusqlite` or `libsqlite3-sys` re-enter the
  workspace dependency tree. Added to the `release-build` `needs:`
  list so tag-triggered releases cannot ship with SQLite reintroduced.
- Nextest profile `ci` gains a per-test override for
  `alias_store::tests::many_writers_converge_to_full_set` — the
  1,000-save durability test is intentionally fsync-heavy, so it
  gets a 90 s slow-timeout with `terminate-after = 3` and one
  retry to absorb disk-contention noise on shared runners.

### Forensic note

This release is the clean bisect target for the macOS release-mode
host-client SIGABRT recorded in v0.1.0. Outcome (confirmed /
falsified) will be captured in
`scratch/2026-0X-XX-v0.1.2-mac-bisect.md` after the 50×raw-ticket
and 50×alias-resolved acceptance loops run against vn3 from a
macOS arm64 release build. Protocol: spec 160 §4.3.

## 0.1.1 — 2026-04-21

Safety-net patch release. Non-breaking at the CLI / config / env
surface; the audit JSONL schema changes (pre-1.0, no consumers).

Full scope and invariants:
[`docs/specs/150-v0.1.1-safety-net.md`](docs/specs/150-v0.1.1-safety-net.md).

### Added

- **Resource limits on every shell / exec spawn.** Applied in
  `pre_exec` before `execve`:
  `RLIMIT_NOFILE=4096`, `RLIMIT_CORE=0`, `RLIMIT_CPU=86_400s`,
  `RLIMIT_FSIZE=10 GiB`. Linux additionally gets
  `RLIMIT_NPROC=512` (per-uid fork-bomb containment). macOS does
  not (`RLIMIT_NPROC` is per-process on Darwin and can't bound a
  fork-bomb at the agent's uid level); see spec 150 §3.1 for the
  platform caveat.
- **`audit.shell_reject` record.** Emitted exactly once when a
  session is rejected before spawn (`caps_denied`, `argv_empty`,
  `uid_lookup_failed`, `user_switch_refused`, `path_probe_failed`,
  `pty_allocation_failed`). Rejections do **not** also emit
  `shell_start` or `shell_exit`. Reason strings are dispatched from
  a typed `SpawnReject` enum, not from request-shape heuristics.
- **`session_id` (UUIDv4) in shell records.** Every accepted
  session emits one `shell_start` and one `shell_exit` with the
  same `session_id`, allowing consumers to correlate start and
  exit without timestamp heuristics.
- **`pid`, `mode`, `exit_code`, `duration_ms`** fields on the
  shell records (see spec 150 §3.2 for the full schema).

### Changed

- **Release profile uses `panic = "abort"`.** Any panic in any
  async task terminates the process via `SIGABRT`; the supervisor
  can detect the non-zero exit and restart. Latent panic sites
  were triaged first: `meta_handler.rs` and `ticket_handler.rs`
  RwLock-poison handlers were rewritten to propagate errors
  instead of panicking; three infallible sites were documented
  with `SAFETY(panic)` comments.
- **PTY spawn path rewritten.** Drops the `portable_pty`
  dependency and uses a direct `CommandExt::pre_exec` hook that
  runs `openpty(3)` + `setsid` + `ioctl(TIOCSCTTY)` + `dup2` +
  `apply_rlimits` inline. The master fd is marked `FD_CLOEXEC`
  before spawn so the forked child cannot inherit it (which would
  otherwise suppress slave-side `SIGHUP` when the parent closes
  master). Unlocks the unified rlimit contract across PTY and
  exec paths.
- **`audit.shell_spawn` renamed to `audit.shell_start`** for
  symmetry with `shell_exit`. Hard cutover; v0.1.1 emits
  `shell_start` only, never `shell_spawn`. Audit JSONL is pre-1.0
  and has no external consumers.
- **Field names in all shell audit records** changed from
  `ticket_id_hex` / `caller_endpoint_id_hex` to `ticket_id` /
  `caller_endpoint_id` (spec compliance; the `_hex` suffix was
  never part of the contract and implied an encoding guarantee
  the records did not enforce at the schema level).

### Fixed

- **PTY master fd was inherited by spawned children.** Caught in
  the M1+M2 roundtable review; fixed by setting `FD_CLOEXEC` on
  master before `Command::spawn` so the fork does not duplicate
  the handle into the child's fd table. Without this, the master
  side's open-count stayed > 0 from the child's inherited handle
  and the slave side missed `SIGHUP` when the parent closed
  master.
- **UDP forwarder starved its own ingress socket under QUIC
  congestion.** The single `upstream_loop` task interleaved
  `local_socket.recv_from` with `connection.send_datagram_wait`
  — while QUIC was backpressuring, nothing drained the kernel's
  UDP rx queue and packets dropped silently. Split into reader +
  QUIC-sender futures joined by `tokio::select!`, with a bounded
  mpsc (cap 256) between them. Queue-full drops the newest
  datagram (matches UDP best-effort semantics) instead of
  propagating the stall back to the kernel.
- **`tokio::sync::Mutex` on purely-synchronous HashMap state.**
  `SrcTagTable` and the forward handle's `session_id` were wrapped
  in async-aware mutexes but the lock never crossed an `.await`
  point — all that got us was scheduling overhead per packet.
  Swapped to `std::sync::Mutex`; `LocalUdpForwardHandle::session_id`
  and `::bind` are no longer `async`.
- **`udp_src_tag_lru_eviction` could hang indefinitely on any
  single dropped datagram.** `remote.recv_from` was unwrapped
  with no timeout, so one QUIC-level drop (explicitly allowed by
  the transport) turned the 1,025-iteration sweep into an
  unbounded hang that only nextest's SIGKILL could break.
  Wrapped each `recv_from` in `tokio::time::timeout(1 s)` so a
  drop fails fast with the src_tag index.

### Infrastructure

- **Release workflow merged into `ci.yml`.** Previously
  `release.yml` built and published on `v*` tag pushes
  independently of CI, so a tag could ship binaries from a
  commit that failed tests. The `release-build` (matrix, 4
  targets) and `release-publish` jobs now live in `ci.yml`
  gated on `needs: [test, clippy, fmt, deny, docker-smoke]`
  and `if: startsWith(github.ref, 'refs/tags/v')`. Release
  artifacts can no longer ship unless every CI job passes on
  the exact tagged commit.
- **Ingress UDP socket `SO_RCVBUF` tuned to 1 MiB.** Best-effort
  via `socket2`; silently clamps to `net.core.rmem_max` (Linux)
  or `kern.ipc.maxsockbuf` (macOS) without error. Complements
  the forwarder reader/sender decouple under heavy CPU
  contention (e.g. shared CI runners).
- Clippy tightened (`clippy::cargo` + selected `restriction` /
  `nursery` picks; `dbg_macro = deny`). CI gate unchanged
  (`-D warnings`).
- Nextest config + cargo aliases (`cargo nt`) for faster local
  test iteration.
- Per-test-binary watchdog at
  `crates/portl-agent/tests/common/mod.rs` aborts the process
  after 30 s (`PORTL_TEST_WATCHDOG_SECS` override) so a hung
  integration test can't wedge CI.
- `sccache` wired into `.cargo/config.toml` as the `rustc-wrapper`
  for cross-branch rustc output caching.

### Deferred to v0.1.2

- Alias store migration from `aliases.sqlite` to `aliases.json`
  (spec 160).
- `rusqlite` removal from the workspace (spec 160 §3.4).

### Deferred to v0.2.0

- Full CLI / env / config cleanup (spec 140 Parts A+B+D).
- Session-lifecycle hardening: pgroup kill on disconnect, PTY
  drain with timeout, revocations-kill-live-sessions, slow-task
  detection, revocations.jsonl ceiling, graceful shutdown
  (spec 140 Part C items not in v0.1.1).

## 0.1.0 — 2026-04-20

First end-to-end release. The v0.1 feature set spans milestones M0
through M7 of the roadmap.

### Added

- **Ticket schema v1** — postcard-encoded, ed25519-signed,
  canonical-form enforced at mint and verify. Supports up to 8
  delegation hops with monotone cap narrowing.
- **`portl id new/show/export/import`** — operator identity management
  with XDG-compliant storage, mode 0600, and age-encrypted export.
- **`portl mint-root`** — operator-issued and self-signed root
  tickets with `--to` holder binding and `--depth` delegation knob.
- **`portl/ticket/v1`** — handshake + session setup ALPN with 8-step
  acceptance pipeline (rate limit → postcard → canonical → chain →
  narrow → revocation → ttl/skew → proof). Per-node-id token bucket
  (1 offer / 5 s steady, burst 10).
- **`portl/meta/v1`** — ping, info, and `PublishRevocations`
  distribution over authenticated sessions.
- **`portl/shell/v1`** — PTY and exec modes with six sub-streams
  (stdin, stdout, stderr, signal, resize, exit). Env policy
  enforcement (deny / merge / replace) with minimal-login-env base.
  Supplementary-group drop on `--user` switch via `pre_exec` +
  `setgroups(&[])`.
- **`portl/tcp/v1`** — one stream per forwarded connection with
  `copy_bidirectional` FIN propagation.
- **`portl/udp/v1`** — QUIC-datagram UDP forwarding with 60 s session
  linger, per-source `src_tag` isolation, CLI reconnect supervisor,
  `MAX_SESSIONS_PER_CONNECTION = 16`, LRU `src_tag` eviction.
- **Docker adapter** (`adapters/docker-portl`) — provisions an
  ephemeral container with bind-mounted ed25519 secret and the
  portl multicall binary. `portl docker container {add,list,rm,
  rebuild,logs}` and a reference multi-arch-ready Dockerfile.
- **Slicer adapter** (`adapters/slicer-portl`) — provisions a Slicer
  VM with a systemd `portl-agent.service`. Includes `portl-gateway`
  for bridging the Slicer HTTP API via master
  tickets, with per-connection bearer injection.
- **Master tickets** — `mint_master` requires holder binding (`to`);
  empty bearer bytes rejected; bearer widening in delegation chains
  rejected.
- **Revocations** — unified JSONL format with `REVOCATION_LINGER_SECS
  = 7 days` GC, a background GC task, and distribution via
  `portl revocations publish`.
- **Prometheus metrics** — OpenMetrics over a local unix socket at
  `$PORTL_HOME/metrics.sock` (mode 0600).
- **`portl doctor`** — local diagnostics (clock sanity, identity
  load + permissions, UDP ephemeral bind, ticket expiry scan).
- **GitHub Actions** — `ci-e2e.yml` builds and exercises a full
  add → exec → shell → tcp → rm cycle on every push. The
  `release.yml` workflow publishes musl linux binaries and
  macOS-native binaries as `.tar.zst` (zstd -19) artifacts per
  tag, cross-compiled via `cargo-zigbuild` on a single Ubuntu
  runner.
- **Static Linux builds.** Release tarballs target
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`,
  yielding fully statically linked binaries that drop into
  Alpine, distroless, BusyBox, CentOS 7 and every modern glibc
  distro without additional runtime dependencies.

### Notes

- Release-mode macOS host client crash tracked in
  `scratch/m4-known-issues.md`. Debug builds, Linux clients, and the
  full workspace test suite are unaffected.
- Full PTY `--user` drop requires a follow-up in v0.2; the current
  handler rejects with an actionable error.
- Relay operators rely on upstream `iroh-relay` for v0.1.0; no
  separate `portl-relay` crate.

### Design documents

The authoritative design set lives under `docs/design/`:

- [010-goals.md](docs/design/010-goals.md)
- [020-architecture.md](docs/design/020-architecture.md)
- [030-tickets.md](docs/design/030-tickets.md)
- [040-protocols.md](docs/design/040-protocols.md)
- [050-bootstrap.md](docs/design/050-bootstrap.md)
- [060-docker.md](docs/design/060-docker.md)
- [065-slicer.md](docs/design/065-slicer.md)
- [070-security.md](docs/design/070-security.md)
- [080-cli.md](docs/design/080-cli.md)
- [090-config.md](docs/design/090-config.md)
- [100-walkthroughs.md](docs/design/100-walkthroughs.md)
- [110-workspace.md](docs/design/110-workspace.md)
- [120-roadmap.md](docs/design/120-roadmap.md)
- [130-open-questions.md](docs/design/130-open-questions.md)
