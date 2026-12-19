# 04 — Protocols (ALPNs)

Each protocol is a separate crate (`portl-proto-*`) implementing a common
trait. Control frames use **postcard** (matching the ticket wire format;
see `030-tickets.md §2.1`). Protocols may specify their own data framing.
All streams are QUIC bidirectional streams. Datagrams are QUIC datagrams
(RFC 9221).

## 1. Common handshake: `portl/ticket/v1`

Every connection begins with exactly one `portl/ticket/v1` stream. No other
streams are served until `TicketAck.ok == true`. The wire format is
specified canonically here; `030-tickets.md §9` cross-references this
section for proof-of-possession semantics.

```
 Client                                                       Agent
   │                                                             │
   │── open bi-stream (ALPN=portl/ticket/v1) ─────────────────────────►│
   │                                                             │
   │── send postcard:                                             │
   │    TicketOffer {                                             │
   │       ticket:        Vec<u8>,          // postcard-encoded   │
   │                                        //   PortlTicket      │
   │                                        //   (terminal)       │
   │       chain:         Vec<Vec<u8>>,     // parent tickets,    │
   │                                        //   root-first;      │
   │                                        //   empty for root   │
   │       proof:         Option<[u8; 64]>, // ed25519 sig,       │
   │                                        //   iff terminal.to  │
   │                                        //   is Some          │
   │       client_nonce:  [u8; 16]          // fresh random       │
   │    }                                                         │
   │                                                             │
   │                                  Agent pipeline (see         │
   │                                  020-architecture.md §4):     │
   │                                   1. per-source-IP rate gate │
   │                                   2. postcard parse          │
   │                                   3. canonicalization check  │
   │                                      (re-encode & compare)   │
   │                                   4. chain verify (§3):      │
   │                                      sig-verify each parent  │
   │                                      BEFORE using its sig    │
   │                                      for parent_ticket_id    │
   │                                      hash match              │
   │                                   5. monotone narrow caps    │
   │                                   6. revocation lookup       │
   │                                      (every ticket in chain) │
   │                                   7. TTL + clock-skew check  │
   │                                   8. proof verify iff `to`:  │
   │                                      proof =                 │
   │                                        ed25519_sign(         │
   │                                          to_priv,            │
   │                                          sha256(             │
   │                                            "portl/ticket-    │
   │                                             pop/v1" ||       │
   │                                            ticket_id ||      │
   │                                            client_nonce))    │
   │                                                             │
   │◄── send postcard:                                            │
   │    TicketAck {                                               │
   │       ok:              bool,                                 │
   │       reason:          Option<AckReason>,    // see below    │
   │       peer_token:      Option<[u8; 16]>,     // iff ok       │
   │       effective_caps:  Option<Capabilities>, // iff ok       │
   │       server_time:     u64                  // unix seconds  │
   │    }                                                         │
   │                                                             │
   │── close stream ──────────────────────────────────────────────│
```

`AckReason` is a small closed enum so clients can branch cleanly
without string parsing:

```
AckReason =
      BadSignature
    | BadChain                // link mismatch, depth exhausted, etc.
    | CapsExceedParent        // non-monotone narrowing
    | NotYetValid             // now + SKEW < not_before
    | Expired                 // now > not_after
    | Revoked                 // ticket_id in revocation set
    | ProofMissing            // to set, proof absent
    | ProofInvalid            // proof sig fails
    | RateLimited             // caller should back off
    | InternalError { detail: Nullable<Text> }
```

`peer_token` accompanies every subsequent stream open as a CBOR preamble:

```
StreamPreamble { peer_token: Bytes(16), alpn: Text }
```

The agent maps `peer_token → effective_caps` and uses it to avoid
re-verifying the ticket on each stream open. `peer_token` is valid for
the lifetime of the QUIC connection only.

## 2. `portl/meta/v1` — ping, info, revocation push

### 2.1 Ping

```
Client                                                   Agent
   │                                                       │
   │── open bi-stream (ALPN=portl/meta/v1) ─────────────────────►│
   │── Preamble + MetaReq::Ping { t_client_us: u64 } ─────►│
   │                                                       │
   │◄── MetaResp::Pong { t_server_us: u64 } ───────────────│
   │                                                       │
   │── close stream ──────────────────────────────────────│
```

### 2.2 Info

```
MetaReq::Info {} →
MetaResp::Info {
    agent_version:    Text,
    supported_alpns:  Array<Text>,
    uptime_s:         u64,
    hostname:         Text,
    os:               Text,
    tags:             Map<Text,Text>,   // orchestrator-injected metadata
}
```

### 2.3 Revocation push

```
Operator (holds revoker ticket)                          Agent
   │                                                       │
   │── MetaReq::PublishRevocations {                       │
   │       items: Array<RevocationRecord>                  │
   │   } ────────────────────────────────────────────────►│
   │                                                       │
   │                                   verify each record  │
   │                                    is signed by a     │
   │                                    trust-root pubkey; │
   │                                    append to /var/lib │
   │                                    /portl/revocations │
   │                                                       │
   │◄── MetaResp::PublishedRevocations {                   │
   │       accepted: u32,                                  │
   │       rejected: Array<{id, reason}>                   │
   │   } ──────────────────────────────────────────────────│
```

## 3. `portl/shell/v1` — PTY + exec

A shell session uses **multiple QUIC sub-streams** opened from a single
control stream. Each data direction gets its own QUIC stream so
QUIC's per-stream flow control does the work — stdout back-pressure
never head-of-line-blocks stdin.

### 3.1 Control stream

The first stream opened for `portl/shell/v1` is the control stream.

```
ShellReq {
    preamble  : StreamPreamble,
    mode      : "shell" | "exec",
    argv      : Nullable<Array<Text>>, // iff mode=exec
    env_patch : Vec<(Text, EnvValue)>, // postcard-encoded; sort by key
                                     // for canonical form; semantically a map
    cwd       : Nullable<Text>,
    pty       : Nullable<PtyCfg>,
    user      : Nullable<Text>,        // drop to which unix user
}

PtyCfg   { term: Text, cols: u16, rows: u16 }
EnvValue = Set(Text) | Unset             // "" sent via Unset clears key
```

### 3.2 Response and stream layout

```
Agent on control stream:
    verifies user ∈ ShellCaps.user_allowlist ∩ policy
    checks pty / exec flags vs caps
    applies env_patch per ShellCaps.env_policy (see §3.5)
    spawns process (with PTY if cfg present)

    writes ShellAck { ok, reason?, pid, session_id } as first CBOR frame.

    If ok: the client then opens additional QUIC sub-streams,
    each carrying session_id + kind as StreamPreamble:

        stdin   : client → agent, raw bytes
        stdout  : agent  → client, raw bytes
        stderr  : agent  → client, raw bytes
        signal  : client → agent, CBOR frames { sig: u8 }
        resize  : client → agent, CBOR frames { cols: u16, rows: u16 }
        exit    : agent  → client, single CBOR frame { code: i32 }

StreamPreamble (for portl/shell/v1 sub-streams) {
    peer_token : Bytes(16),
    alpn       : "portl/shell/v1",
    session_id : Bytes(16),
    kind       : "stdin" | "stdout" | "stderr" |
                 "signal" | "resize" | "exit"
}
```

Closing the control stream from either side tears down the shell
session and all associated sub-streams. Closing `stdin` from the
client sends EOF to the child process; closing `stdout`/`stderr`
from the agent indicates the child closed that fd.

### 3.5 Environment variable semantics

`ShellCaps.env_policy` in the ticket controls how `ShellReq.env_patch`
is combined with the target user's login environment:

| `env_policy` | Behavior |
| --- | --- |
| `Deny` | `env_patch` ignored; child process sees only the target user's login env |
| `Merge { allow: None }` | `env_patch` merged into login env; client-supplied keys override; `Unset` removes keys |
| `Merge { allow: Some([K1, K2, …]) }` | Same as `Merge` but only keys in the allowlist are accepted from `env_patch`; others are silently dropped |
| `Replace { base: [...] }` | Login env discarded; child process sees `base` merged with `env_patch` under the same merge rules |

`env_policy` is part of `ShellCaps` in the ticket schema
(`030-tickets.md §2`), so the shape is proof-carrying: a narrowed
delegation can tighten `env_policy` (e.g. Merge → Merge-with-allowlist,
or Merge → Deny) but cannot widen it.

### 3.3 Sequence diagram

```
Client                                              Agent
  │                                                   │
  │── portl/ticket/v1 handshake done ────────────────│
  │                                                   │
  │── open control stream ALPN=portl/shell/v1 ─────────────►│
  │── ShellReq { mode:"shell", pty, user:"ubuntu" } ─►│
  │                                                   │
  │                                         spawn bash -l in PTY
  │                                                   │
  │◄── ShellAck { ok:true, pid:1234,                  │
  │              session_id:0x9f…}                    │
  │                                                   │
  │── open stdin  sub-stream (kind=stdin)  ──────────►│
  │── open stdout sub-stream (kind=stdout) ──────────►│
  │── open stderr sub-stream (kind=stderr) ──────────►│
  │── open resize sub-stream (kind=resize) ──────────►│
  │── open signal sub-stream (kind=signal) ──────────►│
  │                                                   │
  │── stdin:  "ls\n"                               ──►│
  │◄── stdout: "Desktop  Docs ...\n"                  │
  │── resize: {cols:120, rows:40}                  ──►│
  │   ...                                             │
  │── signal: {sig:2}  (ctrl-C)                    ──►│
  │                                                   │
  │◄── exit (one-shot stream): {code:130}             │
  │── close control stream ──────────────────────────►│
```

QUIC handles flow-control and head-of-line isolation per-stream, so
stdout back-pressure can never block the client from sending a resize
event or a SIGINT.

## 4. `portl/tcp/v1` and `portl/tcp/v2` — TCP port forward

`portl/tcp/v1` uses one stream **per forwarded TCP connection**. It is
connect-only, simple, and stateless on the agent.

### 4.1 Sequence

```
Client                                            Agent                service
  │                                                 │                    │
  │                                                 │                    │
  │  local app connects to 127.0.0.1:3000           │                    │
  │  (bound by portl tcp peer -L 3000:127.0.0.1:22) │                    │
  │                                                 │                    │
  │── open stream ALPN=portl/tcp/v1 ─────────────────────►│                    │
  │── TcpReq {                                      │                    │
  │     preamble,                                   │                    │
  │     host:"127.0.0.1",                           │                    │
  │     port:22                                     │                    │
  │   } ─────────────────────────────────────────── │                    │
  │                                                 │                    │
  │                                      verify caps                     │
  │                                      for tcp:   │                    │
  │                                      host_glob  │                    │
  │                                      match 127… │                    │
  │                                      port 22    │                    │
  │                                      in range   │                    │
  │                                                 │                    │
  │                                      connect 127.0.0.1:22 ─────────►│
  │                                                 │◄── TCP connected ──│
  │                                                 │                    │
  │◄── TcpAck { ok:true }                          │                    │
  │                                                 │                    │
  │  ══════════════ duplex bytes ════════════════════════════════════════│
  │                                                 │                    │
  │  local app closes                               │                    │
  │── FIN on stream ──────────────────────────────►│                    │
  │                                                 │── close ─────────►│
```

### 4.2 Flow control

QUIC stream backpressure propagates end-to-end. When the remote TCP peer
can't drain fast enough, the local `portl-cli` sees the stream back off
and in turn applies TCP backpressure on the local socket. No explicit
windowing frames needed.

### 4.3 `portl/tcp/v2`

`portl/tcp/v2` keeps the `tcp/v1` connect behavior and adds a long-lived
listen control stream for reverse forwarding. Clients should prefer
`tcp/v2` only when `portl/meta/v1` `Info.supported_alpns` advertises it;
otherwise they should continue opening `tcp/v1` connect streams.

```
TcpReqV2 {
    preamble,
    op: TcpOp,
}

TcpOp =
    Connect  { host: Text, port: u16 }
  | Listen   { bind_host: Text, bind_port: u16 }
  | Accepted {
        bind_host: Text,
        bind_port: u16,
        originator_host: Text,
        originator_port: u16,
    }

TcpListenAck {
    ok: bool,
    error: Nullable<Text>,
    bound_port: Nullable<u16>,
}
```

`Connect` is client-originated and uses the same `TcpAck` response as
`tcp/v1`. `Listen` is client-originated, keeps its control stream open, and
returns `TcpListenAck`; when `bind_port` is zero the agent fills
`bound_port` with the kernel-assigned port. Each accepted socket on the
agent opens an agent-originated `tcp/v2` stream with `TcpOp::Accepted`, then
waits for `TcpAck { ok:true }` before duplex byte copying.

The ticket `Capabilities.presence` bit 7 (`TCP_LISTEN_CAP_BIT`) grants TCP
listen permission for the existing `tcp` `PortRule` list. This preserves the
postcard field layout of `Capabilities`: old tickets with `tcp` but without
bit 7 remain connect-only, and delegation cannot add listen permission
because child presence bits must stay within the parent's presence bits.
Wildcard listen rules only permit loopback bind hosts (`localhost`,
`127.0.0.1`, `::1`); explicit host rules are required for non-loopback binds.

### 4.4 `portl/tcp-delta/v2`

Upload compression is opt-in per loopback local forward (`-L …/delta`).
The client opens `portl/tcp-delta/v2` only if `portl/meta/v1`
`Info.supported_alpns` advertises that exact version. If discovery is
unavailable, only an older version is advertised, or the client already
has 64 active delta streams on the authenticated connection, it opens an
ordinary TCP stream from the start.

Delta uses the authenticated `TcpReq`/`TcpAck` connect handshake and
destination checks from `tcp/v1`. After those checks and before dialing,
the agent chooses a mode. It allows up to 64 active compressed streams and
eight resident HTTP history pools per process. Pools are acquired lazily
for authenticated connections; an existing pool can be reused by sibling
streams. If the agent cannot admit a compressed stream or assign its
pool, it selects plain TCP on the **same** stream.

On this ALPN only, a successful `TcpAck` is immediately followed by one
byte, before any service bytes:

| Byte | Forwarding mode |
| --- | --- |
| `0x00` | Plain, unframed TCP in both directions |
| `0x01` | Delta records on upload only; unframed TCP on download |

A rejected request or failed dial has no mode byte. A missing or unknown
mode byte is a protocol error. The client waits for both a successful ACK
and a valid mode before sending payload. Plain mode takes one authorized
destination dial, just like compressed mode; it does not open another
stream or retry the connection.

In compressed mode, `R` carries raw TCP bytes, `H` carries compressed HTTP,
and `W` carries compressed WebSocket text. An upload ends with a zero tag
followed by QUIC FIN. The `P` record carries one complete, uncompressed
HTTP request:

```text
'P' (0x50) | head_len:u16 | body_len:u32 | guard:u64 | head | body
```

Integers are big-endian. The fixed overhead is 15 bytes including the tag.
Lengths count bytes: `head` includes the terminating blank line, and
`body_len` is zero for a bodiless request. The guard is seed-zero XXH64 of
the tag, both encoded lengths, the head, and the body, in wire order
(excluding the guard itself). The agent checks the lengths, guard, and
HTTP framing before writing any part of `P` to the destination.

Portl can compress complete HTTP/1.1 JSON POST bodies with an unambiguous
`Content-Length`, no transfer encoding or `Expect`, and no non-identity
content encoding. Inspected heads are limited to 32 KiB, and eligible
bodies and WebSocket text payloads to 2 MiB. `P` carries recognized
bodiless requests (such as GET or HEAD) and eligible POSTs that are too
small or do not compress enough. It preserves the previous history anchor
and tracks the response boundary so later requests on the same keepalive
connection can still use compression and history.

Unsupported, oversized, ambiguous, or stalled traffic passes through
uncompressed. If an eligible body stalls and its length is known, Portl
passes through the remainder of that request and can resume parsing at
the next exact boundary. It does not search for a boundary in opaque or
ambiguous bytes. TLS remains opaque.

Portl can also compress complete, unfragmented masked text frames after
a supported cleartext WebSocket upgrade. If the request offered
extensions, compression requires an observed valid `101` response
accepting none. Accepted extensions or an unconfirmed upgrade remain
uncompressed; Portl does not delay forwarding to wait for confirmation.
Other WebSocket frames pass through unchanged. WebSocket history stays
on its own stream.

HTTP history reuse requires a supported inference endpoint (such as
`/v1/responses`), a bearer token or API key, and an explicit session
identifier. Reuse is scoped to the destination, credentials, and session
on the current authenticated connection; reconnecting starts fresh.
Without a reliable match, uploads can still compress independently.

Each pool has eight history slots. Portl can retain up to 256 KiB of an
eligible response's body tail per slot, including identity-encoded chunked
SSE, without delaying delivery. Headers, chunk framing, and trailers are
not used as history. A response with exact framing can finish an exchange
without contributing a tail, for example when encoded, sensitive, or an
error. Ambiguous framing or pipelining can disable history on that stream.

The agent validates and reconstructs a complete compressed upload before
writing it to the destination. Setup, protocol, or forwarding failures
do not trigger a protocol switch or replay; earlier writes may already
have reached the service.

### 4.5 `portl/tcp-delta/v3`

On `/delta` listeners, the client selects the newest version it knows
from `Info.supported_alpns`: v3 if advertised, otherwise v2 if advertised,
otherwise ordinary TCP. It does not probe or retry with another version.
A compatible agent advertises and serves both versions under the same
listener-mode TCP policy. Neither version is available through gateways
or for reverse forwarding.

The client stream limit, agent admission and history limits, authenticated
handshake, and mode byte are the same as in v2. Mode `0x00` is unframed
TCP both ways on the same stream. With mode `0x01`, v3 adds an upload
record and frames the download. Applications see the original TCP bytes;
Portl does not terminate TLS, rewrite HTTP, or transcode application data.

#### Upload

The v2 record formats, `P` and `H` size limits, and upload end marker
are unchanged.

For a strictly validated HTTP/1.1 POST with a positive, unambiguous
`Content-Length`, v3 can stream a body that is oversized, content-encoded,
non-JSON, or timed out while being read. It sends the complete head alone
in one `R` record and sends the body in subsequent `R` records, up to the
declared length. The receiver can track the associated reply and resumes
parsing requests only at that exact boundary. Other unsupported or
ambiguous traffic stays raw; Portl does not search for a request boundary
inside opaque bytes.

An additional `M` record is allowed only after a validated WebSocket
`101` that negotiates `permessage-deflate` as the sole extension and
includes `client_no_context_takeover`. It carries one complete,
unfragmented, masked text frame with RSV1 set and a canonical payload
length of 16–256 KiB inclusive:

```text
'M' (0x4d) | head_len:u16 | seq:u64 | base:u64 | keep:u32 | len:u32
           | sum:u64 | payload_len:u32 | guard:u64 | head | payload
```

All integers are big-endian. The fixed prefix is 47 bytes including the
tag. `head` is the original frame header, including the mask key; its
length is 8 or 14 bytes, depending on the payload length. `len` counts
the unmasked, still-deflated payload bytes; `sum` is their seed-zero
XXH64. `guard` is seed-zero XXH64 of the tag, the encoded metadata
between the tag and `guard`, and `head`, in that order.

Sequence numbers start at 1 and advance per `M` on this WebSocket only.
`base = keep = 0` sends the entire payload as a literal seed. Otherwise,
`base` names the preceding `M` record's sequence and `keep` copies that
many bytes from the beginning of its unmasked payload. The record
carries exactly `payload_len = len - keep` literal suffix bytes, which
can be zero. The receiver independently checks the `101` negotiation and
rejects an unconfirmed or invalid `M` before forwarding any of the frame.
It reapplies the original mask without inflating or re-deflating the
payload. `M` keeps one anchor separate from HTTP and `W` history.

The v3 client requires a validated `101` for `W`, even if no extensions
were offered. With no extensions or with supported `permessage-deflate`,
it can use `W` for eligible masked text frames with RSV1 clear.
Intervening raw frames do not update the `M` anchor. Portl does not wait
for another frame; an incomplete `M` candidate has a bounded 8 ms body
wait, after which it passes through raw if still incomplete. Other
extensions, unsupported frames, and opaque traffic pass through raw.

#### Download

Download compression applies only to the body of a tracked, supported
HTTP/1 success response (statuses 200–203 or 207–299) with
`Content-Type: text/event-stream`, no charset other than UTF-8, no
sensitive response headers, and unambiguous `Content-Length` or HTTP/1.1
chunked framing. It can apply even when the associated request was sent
plain or did not qualify for history reuse. Only identity encoding is
eligible: gzip, zstd, and other non-identity-encoded SSE pass through
raw. HTTP headers and trailers are always raw. Ordinary chunk framing
can be in the compressed span; a chunk extension ends eligibility at
its first `;`. HEAD and bodiless responses, errors, and other response
types stay raw. If ambiguity or malformed framing is detected mid-body,
Portl stops compressing without replaying earlier bytes.

After a validated cleartext WebSocket `101`, Portl can try compressing
the opaque bytes after the handshake, including control frames. This
also applies to a supported `permessage-deflate` upgrade: existing
WebSocket deflate bytes are neither inflated nor re-deflated. Once at
least 32 KiB of logical WebSocket bytes have been assessed, Portl stops
compressing that socket if framing and compression together cost more
bytes. Rejected, unconfirmed, or unsupported upgrades and TLS stay raw.
A `101` with sensitive headers such as `Set-Cookie` or ambiguous
negotiation headers does not qualify in either direction.
Repeated unrelated headers such as `Via` or `Vary` do not by themselves
make an upgrade ineligible.

A rolling zstd context never spans two responses or upgraded sockets.
Portl processes at most 8 KiB per read and flushes compressed bytes on
each read, without waiting for another event or a full response. Record
lengths in the following table are big-endian:

| Initial `u16` | Following fields | Meaning |
| --- | --- | --- |
| `0x0000` | none | End; must be followed by QUIC FIN |
| `len` | `len` bytes | Raw literal, 1–8192 bytes; resets the rolling context |
| `0x4000 \| len` | `len` bytes | In-scope literal, 1–16 bytes; preserves the context |
| `0x8000 \| encoded_len` | `plain_len:u16`, then `encoded_len` bytes | Flushed zstd bytes; `plain_len` is 1–8192 and `encoded_len` is 1 through `ZSTD_compressBound(8192) + 6` |

The two flag bits cannot both be set.

Every new zstd context starts with the six-byte frame header
`28 b5 2f fd 00 28`: a 32 KiB window, with no dictionary, content size,
or checksum. Each compressed record contains complete zstd blocks
from an explicit flush.
There is no final zstd block: a raw reset or the end record discards the
context. The decoder forwards literal bytes incrementally and validates
a compressed record's block boundaries and exact decoded length before
forwarding it. Missing or malformed records and bytes after the end are
protocol errors, not a trigger to retry or replay the TCP stream.

## 5. `portl/udp/v1` — UDP port forward

One **control stream** to set up the session, then **QUIC datagrams** for
payload.

### 5.1 Control phase

```
UdpCtlReq {
    preamble,
    session_id : Bytes(8),   // zero on first attach; echoed on reattach
    // list of local binds the client holds open and wants forwarded
    binds: Array<UdpBind>
}

UdpBind {
    local_port_range : (u16, u16),   // what client bound locally
    target           : { host: Text, port_range: (u16, u16) },
}

UdpCtlResp {
    ok         : bool,
    error      : Nullable<Text>,
    session_id : Bytes(8),
}
```

The `session_id` scopes subsequent datagrams to this `UdpCtl` session.

#### Session lifecycle across transport flaps

A UDP session has state both in the agent (the outbound UDP sockets
it has bound to reach the service) and in the client (the `src_tag →
local 5-tuple` mapping used for replies). When the underlying QUIC
connection drops and the client reconnects (e.g. laptop wake, IP
change, transient network blip), applications like mosh expect the
logical session to survive.

```
Session state persistence:

  agent holds the session record for session_id for up to
  UDP_SESSION_LINGER = 60s after the QUIC connection that owns it
  closes. During linger, outbound UDP sockets stay bound and the
  demux table stays populated, so replies keep flowing to the
  (detached) session.

  on reconnect, the client presents its ticket again, then
  re-sends UdpCtlReq with the SAME session_id plus the same
  `binds`. If the session exists and is still within linger,
  the agent re-attaches it to the new QUIC connection and
  returns UdpCtlResp { ok:true, session_id }. Otherwise the
  client starts a fresh session.

  after UDP_SESSION_LINGER expires with no reconnect, the
  session is destroyed and its sockets closed.
```

The 60 s default is a config knob (`[udp] session_linger_secs` in
`090-config.md`). Mosh-quality roaming is the target use case.

### 5.2 Datagram frame (QUIC datagram, not stream)

```
UdpDatagram {
    session_id   : Bytes(8),
    target_port  : u16,
    src_tag      : u32,    // client-chosen; identifies the local src 5-tuple
    payload      : Bytes,
}
```

Encoded tightly (fixed header, then payload) to keep within MTU.

### 5.3 Flow diagram

```
  client machine                                 target

  app ◄── UDP ──┐                                ┌── UDP ──► svc
                │                                │
   src=:54321   │                                │   dst=:60000
                ▼                                ▼
          portl-cli  ───── QUIC datagram ─────► portl-agent
          (maintains                            (demux by
           src_tag ↔                             session_id +
           5-tuple map,                          target_port;
           session_id from                       reply wrapped
           UdpCtlResp)                           with same
                                                 src_tag)
                ▲                                ▲
                └────── reply datagram ──────────┘
          app ◄── UDP ──  routed back to :54321
```

### 5.4 Handling replies

Agent keeps, per `(session_id, src_tag)`, a `SocketAddr` for the real
external peer (if the agent is connecting a new UDP socket per src_tag),
or a local-bind port from a shared socket (if using `recv_from`-style).
Replies arrive as datagrams tagged with the originating `src_tag`; the
client uses that to `sendto` back to the original local source.

### 5.5 Size limits

- QUIC datagram cap: ~1200 bytes after framing.
- Enough for mosh (~300 byte SSP frames), DNS (≤512), most game netcode.
- Oversize payloads are rejected with an error datagram to src_tag; apps
  fall back per their own policies.

## 6. `portl/fs/v1` — minimal file operations (deferred to v0.2)

> **Deferred from v0.1.** `portl/fs/v1` is a nontrivial rabbit hole (symlink
> traversal, sparse files, cross-OS permission bits, chunking,
> resumability) and the v0.1 workaround is adequate:
>
> ```
> portl sh peer 'tar -c PATH' | tar -xC ./local/
> ```
>
> The design sketch below is preserved for v0.2 implementation.

```
FsReq::Stat   { path: Text }
FsReq::List   { path: Text }
FsReq::Get    { path: Text }            // body = stream of bytes back
FsReq::Put    { path: Text, mode: u32 } // body = stream of bytes in
FsReq::Remove { path: Text }
FsReq::Mkdir  { path: Text, mode: u32 }

All constrained by FsCaps.roots and readonly flag.
```

Sequence for `portl cp peer:/etc/issue /tmp/issue`:

```
Client                                            Agent
  │── open stream ALPN=portl/fs/v1 ──────────────────►│
  │── FsReq::Get { path:"/etc/issue" } ────────│
  │                                              │
  │                            verify /etc/issue ∈ roots
  │                            open file
  │◄── FsGetHeader { ok:true, size, mode }      │
  │◄── (stream of bytes)                         │
  │◄── FIN                                       │
```

## 7. `portl/vpn/v1` — TUN-based overlay (optional)

Feature-gated; requires TUN privileges on both ends.

### 7.1 Control stream

```
VpnCtlReq {
    preamble,
    my_ula    : Ipv6Addr,   // must match client's derived ULA
    peer_ula  : Ipv6Addr,   // should match agent's derived ULA
    mtu       : u16,        // negotiated
}

VpnCtlResp {
    ok       : bool,
    error    : Nullable<Text>,
    mtu_final: u16,
}
```

### 7.2 Datagram framing

```
VpnDatagram = raw IPv6 packet   // no extra header; the IP header carries
                                //   src/dst and everything else we need
```

Because both peers have agreed ULAs and there's only one peer per
connection, no session multiplexing is needed.

### 7.3 End-to-end

```
  client app                                       target service
   │                                                  │
   │── IPv6 pkt src=fd7a:…:A::1 dst=fd7a:…:B::1       │
   │                                                  │
   │  kernel route table:                             │
   │    fd7a::/32 → TUN portl0                        │
   │                                                  │
   ▼                                                  │
  portl vpn driver (client)                           │
    reads packet from TUN                             │
    opens QUIC datagram on portl/vpn/v1 conn ────────►│
                                                      │
                                                      ▼
                                           portl-agent vpn service
                                              writes packet to its
                                              TUN portl0 (inside VM)
                                                      │
                                                      ▼
                                             kernel delivers to
                                             target service by its
                                             own routing table
```

## 8. Error model

Common error envelope on any response message. `kind` is a closed
enum so clients can branch on it cleanly without string parsing
(error taxonomy is stable and part of the wire contract):

```
Error {
    kind           : ErrorKind,   // closed enum, see below
    message        : Text,        // human-readable, may be empty
    retry_after_ms : Nullable<u32>,
}

ErrorKind =
      ProtoError          // malformed frame, bad encoding
    | CapDenied           // caps did not authorise this operation
    | NotFound            // path / object not present
    | RateLimited         // caller should back off (see retry_after_ms)
    | Overloaded          // agent cannot accept more work
    | VersionMismatch     // unsupported ALPN version
    | InternalError       // unexpected; check logs
    | Timeout
    | Cancelled
```

Error propagation:

- At `portl/ticket/v1` phase: stream carries `TicketAck { ok:false, reason }`
  then closes; connection stays up so the client can print a clear
  message and retry.
- At per-protocol phase: protocol-specific response with `ok:false`; stream
  closes; other streams in the connection unaffected.
- At transport level: QUIC `ApplicationClose` with short reason code.
  Defined codes:
  - `0x1000` ticket_required
  - `0x1001` policy_denied
  - `0x1002` overloaded
  - `0x1003` version_mismatch
  - `0x1004` shutting_down

## 10. Protocol requirements

All v0.1 protocols run on a single data plane: iroh QUIC (streams
plus datagrams). This table is reference material for future
post-v0.1 work where an alternate data plane (WebRTC, Loom) might
not support every ALPN. If/when that happens, the full
`ProtocolRequirements` design is at
`future/140-transport-abstraction.md`.

| ALPN | Streams | Datagrams | Interactive | Notes |
| --- | --- | --- | --- | --- |
| `portl/ticket/v1` | ✓ | — | no | required on every connection |
| `portl/meta/v1` | ✓ | — | no | ping, info, revocation push |
| `portl/shell/v1` | ✓ (many) | — | yes | PTY latency matters; multi-stream |
| `portl/tcp/v1` | ✓ | — | no | one stream per forwarded conn |
| `portl/tcp/v2` | ✓ | — | no | connect plus reverse TCP listen/accepted streams |
| `portl/tcp-delta/v2` | ✓ | — | no | opt-in upload compression for local forwards |
| `portl/tcp-delta/v3` | ✓ | — | depends | opt-in compression for local forwards, including supported streaming replies |
| `portl/udp/v1` | ✓ control | ✓ data | often | needs datagrams |
| `portl/fs/v1` | ✓ | — | no | v0.2; deferred |
| `portl/vpn/v1` | ✓ control | ✓ data | depends | needs datagrams |

## 9. Versioning

Each ALPN carries a `/vN` suffix. A peer supports a specific version per
ALPN; mismatches are detected at `open_bi()` time (the endpoint rejects
unknown ALPNs). When we revise `portl/shell/v1` incompatibly, it becomes
`portl/shell/v2`; the agent can advertise both during a transition period by
registering two handlers.

The ticket's `alpns` array declares what the ticket authorises. Agent
policy may further restrict to a subset of its compiled-in ALPNs. If a
client tries to open an ALPN not in its authorised set, the agent aborts
the stream with `policy_denied`.
