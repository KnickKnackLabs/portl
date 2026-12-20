//! HTTP dictionaries belong to one authenticated connection, not one TCP socket.
//! A generation names a slot and its exact contents. Both peers derive the
//! caller scope from the HTTP head and bind the slot to that TCP destination.

use std::collections::VecDeque;
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;

use super::codec::Anchor;
use super::response::{Kind, Outcome, Response, Span};
use super::{Version, upload};

const SLOTS: usize = 8;
// Keep the highest distinct generations, not a bitmap of adjacent sequence
// numbers: failed reservations and activity in other slots can leave large gaps.
const REPLAY_WINDOW: usize = 64;
type Scope = [u8; 32];

fn index(seq: u64) -> usize {
    usize::try_from(seq % SLOTS as u64).expect("slot index fits usize")
}

/// Create once per authenticated connection; clone only for streams on that connection.
#[derive(Clone, Default)]
pub struct History(Arc<Mutex<Pool>>);

#[derive(Default)]
struct Pool {
    last_issued: u64,
    slots: [Slot; SLOTS],
    received: [VecDeque<u64>; SLOTS],
}

#[derive(PartialEq, Eq)]
struct Key {
    host: Arc<str>,
    port: u16,
    scope: Scope,
}

// The same eight slots hold both pending and published bodies. A key without a
// reply is exclusively reserved, including during compression and response parsing.
#[derive(Default)]
struct Slot {
    seq: u64,
    key: Option<Key>,
    body: Bytes,
    response: Option<Response>,
    reply: Option<Bytes>,
    // Client only. Keep exactly one publication until compression decides if
    // this generation will be sent. `based` outlives it until implicit receipt.
    previous: Option<(Key, Anchor)>,
    based: bool,
}

impl Slot {
    fn claim(&mut self, seq: u64, key: Key) -> Option<(Key, Anchor)> {
        let old = mem::replace(
            self,
            Self {
                seq,
                key: Some(key),
                ..Self::default()
            },
        );
        Some((
            old.key?,
            Anchor {
                seq: old.seq,
                body: old.body,
                reply: old.reply?,
            },
        ))
    }

    fn rollback(&mut self) {
        if let Some((key, anchor)) = self.previous.take() {
            *self = Self {
                seq: anchor.seq,
                key: Some(key),
                body: anchor.body,
                reply: Some(anchor.reply),
                ..Self::default()
            };
        } else {
            self.discard();
        }
    }

    fn discard(&mut self) {
        // Keep the watermark even on cancellation: an older stream can arrive late.
        *self = Self {
            seq: self.seq,
            ..Self::default()
        };
    }
}

impl Pool {
    fn current(&mut self, seq: u64) -> Option<&mut Slot> {
        let slot = &mut self.slots[index(seq)];
        (slot.seq == seq && slot.key.is_some()).then_some(slot)
    }

    fn remember(&mut self, seq: u64) -> Result<()> {
        let seen = &mut self.received[index(seq)];
        // Normal ordered traffic only appends, including after eviction.
        let mut pos = if seen.back().is_none_or(|&last| last < seq) {
            seen.len()
        } else {
            let Err(pos) = seen.binary_search(&seq) else {
                bail!("duplicate HTTP history generation");
            };
            pos
        };
        if seen.len() == REPLAY_WINDOW {
            ensure!(pos != 0, "HTTP history generation outside replay window");
            seen.pop_front();
            pos -= 1;
        }
        seen.insert(pos, seq);
        Ok(())
    }

    fn reserve(&mut self, key: Key) -> Option<(u64, Option<Anchor>)> {
        // A tentative eviction still owns the old key. Letting another writer
        // fork it here could restore two different generations on rollback.
        if self
            .slots
            .iter()
            .any(|s| s.previous.as_ref().is_some_and(|(old, _)| *old == key))
        {
            return None;
        }
        // Consider each slot once, in sequence order. Never wrap to a used id.
        let mut candidates = (self.last_issued.checked_add(1)?..=u64::MAX).take(SLOTS);
        let existing = self.slots.iter().position(|s| s.key.as_ref() == Some(&key));
        let seq = if let Some(i) = existing {
            // A busy identity must not fork into a second, independently writable slot.
            self.slots[i].reply.as_ref()?;
            candidates.find(|&n| index(n) == i)?
        } else {
            // Prefer vacant slots, then evict the oldest completed generation.
            candidates
                .filter(|&n| {
                    let slot = &self.slots[index(n)];
                    slot.key.is_none() || slot.reply.is_some()
                })
                .min_by_key(|&n| {
                    let slot = &self.slots[index(n)];
                    slot.key.is_some().then_some(slot.seq)
                })?
        };
        self.last_issued = seq;
        let slot = &mut self.slots[index(seq)];
        slot.previous = slot.claim(seq, key);
        slot.based = existing.is_some();
        let anchor = if slot.based {
            slot.previous.as_ref().map(|(_, anchor)| anchor.clone())
        } else {
            None
        };
        Some((seq, anchor))
    }
}

impl History {
    fn pool(&self) -> MutexGuard<'_, Pool> {
        self.0.lock().expect("HTTP history mutex poisoned")
    }

    fn invalidate(&self, seq: u64) {
        if let Some(slot) = self.pool().current(seq) {
            slot.rollback();
        }
    }
}

enum Stream {
    Idle,
    Reserved(u64),
    Switching,
    Upgraded(Kind),
    Pending(u64),
    Skipping(Response),
    // The client may already have sent a request referencing the valid first
    // response before it received the surplus. Decode it, but never track it.
    Surplus,
    // A disabled stream may still have one outbound record referencing a
    // dictionary. Don't let another socket overtake it and evict that base.
    Disabled(Option<u64>),
}

impl Stream {
    fn after_response(surplus: bool) -> Self {
        if surplus {
            history_disabled("surplus");
            Self::Surplus
        } else {
            Self::Idle
        }
    }
}

fn history_disabled(reason: &'static str) {
    tracing::info!(
        target: "portl_delta",
        event = "portl.delta.history_disabled",
        reason,
    );
}

struct ExchangeState {
    stream: Stream,
    // Losing HTTP reply correlation doesn't necessarily end request parsing.
    // Only the first opaque upload may itself be a complete upgrade request.
    opaque_upload: bool,
}

pub(super) struct Exchange {
    pub(super) upgrade: upload::UpgradeObserver,
    pub(super) version: Version,
    history: History,
    host: Arc<str>,
    port: u16,
    // Take the stream lock before either the pool or upgrade observer. Never
    // hold the pool while observing a reply or a stream lock across I/O.
    state: Mutex<ExchangeState>,
}

impl Exchange {
    pub(super) fn new(history: History, host: &str, port: u16, version: Version) -> Self {
        Self {
            upgrade: upload::UpgradeObserver::default(),
            version,
            history,
            host: Arc::from(host),
            port,
            state: Mutex::new(ExchangeState {
                stream: Stream::Idle,
                opaque_upload: false,
            }),
        }
    }

    fn key(&self, scope: Scope) -> Key {
        Key {
            host: Arc::clone(&self.host),
            port: self.port,
            scope,
        }
    }

    fn state(&self) -> MutexGuard<'_, ExchangeState> {
        self.state.lock().expect("HTTP exchange mutex poisoned")
    }

    pub(super) fn reserve(&self, scope: Option<Scope>) -> (u64, Option<Anchor>) {
        let stream = &mut self.state().stream;
        let Stream::Idle = *stream else {
            // Pipelining breaks the one-request/one-response correspondence.
            self.disable(stream, "pipeline");
            return (0, None);
        };
        let Some(scope) = scope else {
            return (0, None);
        };
        let Some((seq, anchor)) = self.history.pool().reserve(self.key(scope)) else {
            return (0, None);
        };
        *stream = Stream::Reserved(seq);
        (seq, anchor)
    }

    pub(super) fn lookup(
        &self,
        seq: u64,
        base: u64,
        scope: Option<Scope>,
    ) -> Result<Option<Anchor>> {
        if seq == 0 {
            ensure!(base == 0, "untracked HTTP request cannot use a base");
            return Ok(None);
        }
        let Some(scope) = scope else {
            bail!("missing HTTP history scope");
        };
        let stream = &mut self.state().stream;
        if !matches!(*stream, Stream::Idle | Stream::Surplus) {
            bail!("unexpected HTTP history on untracked stream");
        }
        let key = self.key(scope);
        let mut pool = self.history.pool();
        let slot = &pool.slots[index(seq)];
        let stale = seq < slot.seq;
        if base != 0 {
            ensure!(
                seq > slot.seq
                    && slot.seq == base
                    && slot.key.as_ref() == Some(&key)
                    && slot.reply.is_some(),
                "HTTP history base unavailable"
            );
        }
        pool.remember(seq)?;
        if stale {
            // An unseen independent upload can arrive after its replacement.
            // Decode it without ever claiming the newer generation.
            *stream = if matches!(*stream, Stream::Surplus) {
                Stream::Disabled(None)
            } else {
                Stream::Reserved(seq)
            };
            return Ok(None);
        }
        let slot = &mut pool.slots[index(seq)];
        let previous = slot.claim(seq, key);
        let anchor = if base == 0 {
            None
        } else {
            previous.map(|(_, anchor)| anchor)
        };
        if matches!(*stream, Stream::Surplus) {
            slot.discard();
            *stream = Stream::Disabled(None);
        } else {
            *stream = Stream::Reserved(seq);
        }
        Ok(anchor)
    }

    pub(super) fn plain(&self, head_only: bool) {
        let stream = &mut self.state().stream;
        match *stream {
            Stream::Idle => {}
            // Only the client can fall back during compression. Neither peer
            // has sent/received this generation, so undo the tentative eviction.
            Stream::Reserved(seq) => self.history.invalidate(seq),
            Stream::Disabled(Some(seq)) => {
                // Surplus may have arrived while the encoder was running. A
                // later plain request must NOT release an already sent pin.
                if let Some(slot) = self.history.pool().current(seq)
                    && slot.previous.is_some()
                {
                    slot.rollback();
                    *stream = Stream::Disabled(None);
                }
                return;
            }
            _ => {
                self.disable(stream, "pipeline");
                return;
            }
        }
        *stream = Stream::Skipping(Response::skipping(head_only).with_version(self.version));
    }

    pub(super) fn begin(&self, seq: u64, body: Bytes) {
        if seq == 0 {
            self.plain(false);
            return;
        }
        let stream = &mut self.state().stream;
        if matches!(*stream, Stream::Disabled(Some(current)) if current == seq) {
            // Correlation was lost during compression. Commit the eviction
            // without retaining a body; only a based record needs the pin.
            if let Some(slot) = self.history.pool().current(seq) {
                slot.previous = None;
                if !slot.based {
                    slot.discard();
                    *stream = Stream::Disabled(None);
                }
            }
            return;
        }
        if !matches!(*stream, Stream::Reserved(current) if current == seq) {
            return;
        }
        let mut pool = self.history.pool();
        let Some(slot) = pool.current(seq) else {
            // A newer independent upload overtook this one before dispatch.
            // Consume exactly one response as before, without promoting it.
            drop(pool);
            history_disabled("superseded");
            *stream = Stream::Skipping(Response::skipping(false));
            return;
        };
        slot.previous = None;
        slot.body = body;
        slot.response = Some(Response::new().with_version(self.version));
        *stream = Stream::Pending(seq);
    }

    fn disable(&self, stream: &mut Stream, reason: &'static str) {
        let pin = match *stream {
            Stream::Disabled(_) => return,
            Stream::Surplus => {
                *stream = Stream::Disabled(None);
                return;
            }
            Stream::Reserved(seq) | Stream::Pending(seq) => {
                self.history.pool().current(seq).and_then(|slot| {
                    if slot.previous.is_some() || slot.based {
                        // Keep the tentative publication until plain/begin or
                        // hold just the key and generation until stream drop.
                        slot.body = Bytes::new();
                        slot.response = None;
                        Some(seq)
                    } else {
                        slot.discard();
                        None
                    }
                })
            }
            Stream::Idle | Stream::Skipping(_) | Stream::Switching | Stream::Upgraded(_) => None,
        };
        *stream = Stream::Disabled(pin);
        history_disabled(reason);
    }

    pub(super) fn bypass(&self) {
        let mut state = self.state();
        state.opaque_upload = true;
        self.disable(&mut state.stream, "raw");
    }

    pub(super) fn allows_masked(&self) -> bool {
        self.version == Version::V3 && self.upgrade.allows_masked()
    }

    // W is also valid without a scoped upgrade (notably on v2). It must not
    // let a pending HTTP response publish a dictionary or open a new scope.
    pub(super) fn websocket(&self) {
        let mut state = self.state();
        if !matches!(state.stream, Stream::Upgraded(_)) {
            state.opaque_upload = true;
            self.disable(&mut state.stream, "raw");
        }
    }

    // Agent only, before dispatch. A switch request must be a whole raw
    // record at a trusted HTTP boundary. Later raw frames (including control
    // frames) are not new requests and must not cancel the watcher or scope.
    pub(super) fn raw(&self, bytes: &[u8]) {
        let mut state = self.state();
        if mem::replace(&mut state.opaque_upload, true) {
            return;
        }
        if self.version == Version::V3
            && let Some(switch) = upload::upgrade_request(bytes)
        {
            // Even after a failed HTTP reply, the peer can negotiate M.
            // Only an idle exchange may also promote the download.
            self.upgrade.arm(switch);
            if matches!(state.stream, Stream::Idle) {
                state.stream = Stream::Switching;
                return;
            }
        }
        self.disable(&mut state.stream, "raw");
    }

    pub(super) fn observe(&self, bytes: &[u8]) -> Span {
        if bytes.is_empty() {
            return Span::RAW;
        }
        let stream = &mut self.state().stream;
        let upgrade = self.upgrade.observe(bytes);
        match stream {
            Stream::Pending(seq) => {
                let seq = *seq;
                self.observe_pending(stream, seq, |response| response.feed(bytes))
            }
            Stream::Skipping(response) => {
                let (outcome, span) = response.feed(bytes);
                match outcome {
                    Outcome::Pending => {}
                    Outcome::Discard { surplus } => *stream = Stream::after_response(surplus),
                    Outcome::Complete(_) => *stream = Stream::Idle,
                    Outcome::CompleteWithSurplus(_) => *stream = Stream::after_response(true),
                    Outcome::Unsupported => self.disable(stream, "unsupported_response"),
                }
                span
            }
            Stream::Switching => {
                let Some((start, negotiated)) = upgrade else {
                    return Span::RAW;
                };
                let kind = match negotiated {
                    upload::Negotiated::Plain => Kind::Ws,
                    upload::Negotiated::Pmd { .. } => Kind::Pmd,
                    upload::Negotiated::Unsupported => {
                        self.disable(stream, "unsupported_upgrade");
                        return Span::RAW;
                    }
                };
                *stream = Stream::Upgraded(kind);
                Span::new(kind, start..bytes.len())
            }
            Stream::Upgraded(kind) => Span::new(*kind, 0..bytes.len()),
            Stream::Idle => {
                *stream = Stream::after_response(true);
                Span::RAW
            }
            Stream::Reserved(_) => {
                self.disable(stream, "early_response");
                Span::RAW
            }
            Stream::Surplus | Stream::Disabled(_) => Span::RAW,
        }
    }

    fn observe_pending(
        &self,
        stream: &mut Stream,
        seq: u64,
        feed: impl FnOnce(&mut Response) -> (Outcome, Span),
    ) -> Span {
        // Move just the observer out while feeding. Supersession can still drop
        // the body immediately; recheck the generation before publishing anything.
        let response = self
            .history
            .pool()
            .current(seq)
            .and_then(|slot| slot.response.take());
        let Some(mut response) = response else {
            self.disable(stream, "superseded");
            return Span::RAW;
        };
        let (outcome, span) = feed(&mut response);
        let mut pool = self.history.pool();
        let Some(slot) = pool.current(seq) else {
            drop(pool);
            self.disable(stream, "superseded");
            return Span::RAW;
        };
        let surplus = match outcome {
            Outcome::Pending => {
                slot.response = Some(response);
                return span;
            }
            Outcome::Complete(reply) => {
                // The agent observes before forwarding; receipt of the same end
                // on the client is therefore proof that the agent has this base.
                slot.reply = Some(reply);
                false
            }
            Outcome::CompleteWithSurplus(reply) => {
                // Match two separate reads: publish the exact first response
                // and stop correlating subsequent requests on this stream.
                slot.reply = Some(reply);
                true
            }
            Outcome::Discard { surplus } => {
                slot.discard();
                surplus
            }
            Outcome::Unsupported => {
                drop(pool);
                self.disable(stream, "unsupported_response");
                return Span::RAW;
            }
        };
        drop(pool);
        *stream = Stream::after_response(surplus);
        span
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Stream::Reserved(seq) | Stream::Pending(seq) | Stream::Disabled(Some(seq)) =
            self.state().stream
        {
            self.history.invalidate(seq);
        }
    }
}

#[cfg(test)]
mod agent_model;
#[cfg(test)]
mod client_model;

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: Scope = [1; 32];
    const REQUEST: &[u8] = b"{\"first\":true}";
    const RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

    fn socket(history: &History) -> Exchange {
        Exchange::new(history.clone(), "localhost", 8317, Version::V2)
    }

    fn streaming(history: &History) -> Exchange {
        Exchange::new(history.clone(), "localhost", 8317, Version::V3)
    }

    fn start(exchange: &Exchange, caller: Scope) -> u64 {
        let (seq, base) = exchange.reserve(Some(caller));
        assert_ne!(seq, 0);
        assert!(base.is_none());
        exchange.begin(seq, Bytes::from_static(REQUEST));
        seq
    }

    #[test]
    fn pooled_sockets_share_only_after_both_saw_the_end() -> Result<()> {
        let client = History::default();
        let agent = History::default();
        let first = socket(&client);
        let server = socket(&agent);
        let seq = start(&first, CALLER);
        assert!(server.lookup(seq, 0, Some(CALLER))?.is_none());
        server.begin(seq, Bytes::from_static(REQUEST));
        let (prefix, end) = RESPONSE.split_at(RESPONSE.len() - 1);
        server.observe(prefix);
        first.observe(prefix);
        assert!(socket(&agent).lookup(seq + 8, seq, Some(CALLER)).is_err());
        server.observe(end);
        assert_eq!(socket(&client).reserve(Some(CALLER)).0, 0);
        first.observe(end);
        drop(first);
        drop(server);

        let next = socket(&client);
        let (new_seq, base) = next.reserve(Some(CALLER));
        assert!(new_seq > seq);
        assert_eq!(index(new_seq), index(seq));
        let base = base.expect("completed response must publish a dictionary");
        assert_eq!(base.seq, seq);
        assert_eq!(base.body, REQUEST);
        assert_eq!(base.reply, &b"{}"[..]);
        let peer = socket(&agent);
        let remote = peer
            .lookup(new_seq, seq, Some(CALLER))?
            .expect("agent saw the same end");
        assert_eq!(remote.body, base.body);
        assert_eq!(remote.reply, base.reply);
        assert!(
            socket(&History::default())
                .lookup(new_seq, seq, Some(CALLER))
                .is_err()
        );
        assert!(
            socket(&History::default())
                .reserve(Some(CALLER))
                .1
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn only_explicit_matching_credentials_and_destination_can_reuse() {
        let history = History::default();
        let first = socket(&history);
        let seq = start(&first, CALLER);
        first.observe(RESPONSE);
        let anonymous = socket(&history);
        assert!(matches!(anonymous.reserve(None), (0, None)));
        anonymous.begin(0, Bytes::from_static(REQUEST));
        anonymous.observe(RESPONSE);
        let (_, base) = anonymous.reserve(Some(CALLER));
        assert_eq!(base.expect("identified after independent reply").seq, seq);
        anonymous.plain(false);
        start(&socket(&history), [2; 32]);
        start(
            &Exchange::new(history.clone(), "other", 8317, Version::V2),
            CALLER,
        );
        start(
            &Exchange::new(history, "localhost", 8318, Version::V2),
            CALLER,
        );
        assert_eq!(first.reserve(Some(CALLER)).1.expect("same caller").seq, seq);
    }

    #[test]
    fn plain_get_head_and_tiny_post_skip_exactly_one_reply() -> Result<()> {
        let client = socket(&History::default());
        let agent = socket(&History::default());
        let mut seq = start(&client, CALLER);
        agent.lookup(seq, 0, Some(CALLER))?;
        agent.begin(seq, Bytes::from_static(REQUEST));
        agent.observe(RESPONSE);
        client.observe(RESPONSE);
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 800\r\n\r\n";
        for (head_only, response) in [
            (false, RESPONSE),
            (true, head.as_slice()),
            (false, RESPONSE),
        ] {
            let (prefix, end) = response.split_at(response.len() - 1);
            for side in [&agent, &client] {
                side.plain(head_only);
                side.observe(prefix);
                side.observe(end);
            }
            let (next, anchor) = client.reserve(Some(CALLER));
            assert_eq!(anchor.expect("same socket stays warm").seq, seq);
            assert_eq!(
                agent
                    .lookup(next, seq, Some(CALLER))?
                    .expect("matching base")
                    .seq,
                seq
            );
            for side in [&agent, &client] {
                side.begin(next, Bytes::from_static(REQUEST));
                side.observe(RESPONSE);
            }
            seq = next;
        }
        Ok(())
    }

    #[test]
    fn plain_fallback_restores_sibling_base_without_reissuing_generation() -> Result<()> {
        let clients = History::default();
        let agents = History::default();
        let client = socket(&clients);
        let agent = socket(&agents);
        let seq = start(&client, CALLER);
        agent.lookup(seq, 0, Some(CALLER))?;
        agent.begin(seq, Bytes::from_static(REQUEST));
        agent.observe(RESPONSE);
        client.observe(RESPONSE);
        let (unused, base) = client.reserve(Some(CALLER));
        assert_eq!(base.expect("warm compressor").seq, seq);
        assert_eq!(socket(&clients).reserve(Some(CALLER)).0, 0);
        client.plain(false);
        agent.plain(false);

        let sibling = socket(&clients);
        let peer = socket(&agents);
        let (next, anchor) = sibling.reserve(Some(CALLER));
        assert!(next > unused);
        assert_eq!(anchor.expect("restored generation").seq, seq);
        assert_eq!(
            peer.lookup(next, seq, Some(CALLER))?
                .expect("agent still warm")
                .seq,
            seq
        );
        for side in [&peer, &sibling] {
            side.begin(next, Bytes::from_static(b"new"));
            side.observe(RESPONSE);
        }
        agent.observe(RESPONSE);
        client.observe(RESPONSE);
        let (later, anchor) = client.reserve(Some(CALLER));
        assert_eq!(anchor.expect("sibling won").seq, next);
        assert_eq!(
            agent
                .lookup(later, next, Some(CALLER))?
                .expect("matching base")
                .body,
            "new"
        );
        Ok(())
    }

    #[test]
    fn rollback_after_tentative_eviction_restores_only_the_old_identity() {
        let history = History::default();
        let first = socket(&history);
        let old = start(&first, CALLER);
        first.observe(RESPONSE);
        for caller in 2..=8 {
            let other = socket(&history);
            start(&other, [caller; 32]);
            other.observe(RESPONSE);
        }
        let newcomer = socket(&history);
        let (seq, base) = newcomer.reserve(Some([9; 32]));
        assert!(base.is_none());
        assert_eq!(index(seq), index(old));
        assert_eq!(socket(&history).reserve(Some(CALLER)).0, 0);
        assert_eq!(socket(&history).reserve(Some([9; 32])).0, 0);
        newcomer.plain(false);
        let (_, base) = first.reserve(Some(CALLER));
        assert_eq!(base.expect("prior key restored").seq, old);
        start(&socket(&history), [9; 32]);
    }

    #[test]
    fn wrong_destination_slot_or_generation_does_not_consume_agent_base() -> Result<()> {
        let history = History::default();
        let first = socket(&history);
        first.lookup(1, 0, Some(CALLER))?;
        first.begin(1, Bytes::from_static(REQUEST));
        first.observe(RESPONSE);
        assert!(
            Exchange::new(history.clone(), "other", 8317, Version::V2)
                .lookup(9, 1, Some(CALLER))
                .is_err()
        );
        assert!(
            Exchange::new(history.clone(), "localhost", 8318, Version::V2)
                .lookup(9, 1, Some(CALLER))
                .is_err()
        );
        let next = socket(&history);
        assert!(next.lookup(0, 1, None).is_err());
        assert!(next.lookup(1, 0, Some(CALLER)).is_err());
        assert!(next.lookup(10, 1, Some(CALLER)).is_err());
        assert!(next.lookup(17, 9, Some(CALLER)).is_err());
        assert!(next.lookup(9, 1, None).is_err());
        assert!(next.lookup(9, 1, Some([2; 32])).is_err());
        assert_eq!(
            next.lookup(9, 1, Some(CALLER))?.expect("base retained").seq,
            1
        );
        Ok(())
    }

    #[test]
    fn overlapping_scopes_and_capacity_never_steal_a_pending_slot() {
        let history = History::default();
        let mut active = Vec::new();
        for caller in 1..=8 {
            let exchange = socket(&history);
            let seq = start(&exchange, [caller; 32]);
            assert!(matches!(
                socket(&history).reserve(Some([caller; 32])),
                (0, None)
            ));
            active.push((exchange, seq, caller));
        }
        assert!(matches!(socket(&history).reserve(Some([9; 32])), (0, None)));
        let (finished, old, _) = &active[0];
        finished.observe(RESPONSE);
        let evicted = start(&socket(&history), [9; 32]);
        assert_eq!(index(evicted), index(*old));
        for (exchange, seq, caller) in &active[1..] {
            exchange.observe(RESPONSE);
            let (_, anchor) = socket(&history).reserve(Some([*caller; 32]));
            assert_eq!(anchor.expect("busy slot was protected").seq, *seq);
        }
    }

    #[test]
    fn cancellation_bypass_and_pipelining_do_not_publish() {
        let history = History::default();
        let cancelled = socket(&history);
        let (abandoned, _) = cancelled.reserve(Some(CALLER));
        assert_ne!(abandoned, 0);
        drop(cancelled);
        let partial = socket(&history);
        assert!(start(&partial, CALLER) > abandoned);
        partial.observe(&RESPONSE[..RESPONSE.len() - 1]);
        drop(partial);
        let raw = socket(&history);
        start(&raw, CALLER);
        raw.bypass();
        raw.observe(RESPONSE);
        assert_eq!(raw.reserve(Some(CALLER)).0, 0);
        let pipelined = socket(&history);
        start(&pipelined, CALLER);
        assert_eq!(pipelined.reserve(Some([2; 32])).0, 0);
        pipelined.observe(RESPONSE);
        assert_eq!(pipelined.reserve(Some(CALLER)).0, 0);
        start(&socket(&history), CALLER);
    }

    #[test]
    fn losing_correlation_pins_only_the_in_flight_base_until_drop() {
        for early in [true, false] {
            let history = History::default();
            let client = socket(&history);
            let first = start(&client, CALLER);
            client.observe(RESPONSE);
            let (seq, base) = client.reserve(Some(CALLER));
            assert_eq!(base.expect("warm request").seq, first);
            if early {
                client.observe(b"early");
            }
            client.begin(seq, Bytes::from_static(REQUEST));
            client.plain(false);
            client.observe(RESPONSE);
            assert_eq!(socket(&history).reserve(Some(CALLER)).0, 0);
            client.websocket();
            let mut active = Vec::new();
            for caller in 2..=8 {
                let other = socket(&history);
                assert_ne!(index(start(&other, [caller; 32])), index(seq));
                active.push(other);
            }
            assert_eq!(socket(&history).reserve(Some([9; 32])).0, 0);
            drop(client);
            let next = start(&socket(&history), CALLER);
            assert_eq!(index(next), index(seq));
            assert!(next > seq);
        }
    }

    #[test]
    fn late_independent_is_delivered_once_and_cannot_advance_or_revoke_history() -> Result<()> {
        let history = History::default();
        let latest = socket(&history);
        latest.lookup(9, 0, Some(CALLER))?;
        latest.begin(9, Bytes::from_static(REQUEST));
        let late = socket(&history);
        assert!(late.lookup(1, 0, Some(CALLER))?.is_none());
        late.begin(1, Bytes::from_static(b"late independent"));
        assert!(socket(&history).lookup(1, 0, Some(CALLER)).is_err());
        latest.observe(RESPONSE);
        late.observe(RESPONSE);
        assert!(socket(&history).lookup(9, 0, Some(CALLER)).is_err());
        assert!(late.lookup(1, 9, Some(CALLER)).is_err());
        let base = late
            .lookup(17, 9, Some(CALLER))?
            .expect("newer request preserved");
        assert_eq!(base.body, REQUEST);
        assert_eq!(base.reply, &b"{}"[..]);
        Ok(())
    }

    #[test]
    fn replay_window_counts_distinct_generations_even_across_large_gaps() -> Result<()> {
        let history = History::default();
        for n in 1..=REPLAY_WINDOW as u64 {
            socket(&history).lookup(1 + 4096 * n, 0, Some(CALLER))?;
        }
        assert!(socket(&history).lookup(1, 0, Some(CALLER)).is_err());
        assert!(socket(&history).lookup(4097, 0, Some(CALLER)).is_err());
        assert!(socket(&history).lookup(4121, 0, Some(CALLER))?.is_none());
        assert!(socket(&history).lookup(4121, 0, Some(CALLER)).is_err());
        assert!(socket(&history).lookup(4105, 0, Some(CALLER)).is_err());
        assert!(socket(&history).lookup(4129, 0, Some(CALLER))?.is_none());
        Ok(())
    }

    #[test]
    fn stale_begin_response_and_drop_cannot_overwrite_a_newer_writer() -> Result<()> {
        let history = History::default();
        let delayed = socket(&history);
        delayed.lookup(1, 0, Some(CALLER))?;
        let stale = socket(&history);
        stale.lookup(9, 0, Some(CALLER))?;
        stale.begin(9, Bytes::from_static(b"stale"));
        let abandoned = socket(&history);
        abandoned.lookup(17, 0, Some(CALLER))?;
        let current = socket(&history);
        current.lookup(25, 0, Some(CALLER))?;
        current.begin(25, Bytes::from_static(REQUEST));
        delayed.begin(1, Bytes::from_static(b"late"));
        stale.observe(RESPONSE);
        drop(abandoned);
        assert!(socket(&history).lookup(17, 0, Some(CALLER)).is_err());
        current.observe(RESPONSE);
        let anchor = socket(&history)
            .lookup(33, 25, Some(CALLER))?
            .expect("latest writer");
        assert_eq!(anchor.body, REQUEST);
        assert!(socket(&history).lookup(25, 0, Some(CALLER)).is_err());
        Ok(())
    }

    #[test]
    fn supersession_while_feeding_cannot_publish_under_the_new_generation() -> Result<()> {
        let history = History::default();
        let old = socket(&history);
        let new = socket(&history);
        old.lookup(1, 0, Some(CALLER))?;
        old.begin(1, Bytes::from_static(b"old"));

        // The pool lock is released for parsing. Schedule the other stream
        // after the response is complete but before its receipt is published.
        old.observe_pending(&mut old.state().stream, 1, |response| {
            let result = response.feed(RESPONSE);
            new.lookup(9, 0, Some(CALLER))
                .expect("new independent upload");
            result
        });
        let next = socket(&history);
        assert!(
            next.lookup(17, 9, Some(CALLER)).is_err(),
            "claim 1, begin 1, feed 1, claim 9, publish 1 made unconfirmed base 9 available"
        );
        new.begin(9, Bytes::from_static(REQUEST));
        new.observe(RESPONSE);
        let base = next
            .lookup(17, 9, Some(CALLER))?
            .expect("confirmed generation");
        assert_eq!(base.body, REQUEST);
        assert_eq!(base.reply, &b"{}"[..]);
        Ok(())
    }

    #[test]
    fn simultaneous_first_requests_elect_one_writer_for_a_scope() {
        let history = History::default();
        let left = socket(&history);
        let right = socket(&history);
        let gate = std::sync::Barrier::new(2);
        let reserve = |exchange: &Exchange| {
            gate.wait();
            exchange.reserve(Some(CALLER)).0
        };
        let (a, b) = std::thread::scope(|scope| {
            let other = scope.spawn(|| reserve(&left));
            let b = reserve(&right);
            (other.join().expect("reserve writer"), b)
        });
        assert_ne!(a == 0, b == 0);
        let (writer, independent, seq) = if a == 0 {
            (&right, &left, b)
        } else {
            (&left, &right, a)
        };
        writer.begin(seq, Bytes::from_static(REQUEST));
        independent.begin(0, Bytes::from_static(b"untracked"));
        independent.observe(RESPONSE);
        writer.observe(RESPONSE);
        let (_, anchor) = socket(&history).reserve(Some(CALLER));
        assert_eq!(anchor.expect("winning request published").body, REQUEST);
    }

    #[test]
    fn rejected_request_is_retired_but_gzip_and_next_success_stay_warm() {
        let history = History::default();
        let client = socket(&history);
        start(&client, CALLER);
        client.observe(b"HTTP/1.1 429 Busy\r\nContent-Length: 2\r\n\r\nx");
        assert_eq!(socket(&history).reserve(Some(CALLER)).0, 0);
        client.observe(b"y");
        let compressed = start(&client, CALLER);
        client.observe(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
              Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n\x1f",
        );
        assert_eq!(socket(&history).reserve(Some(CALLER)).0, 0);
        client.observe(b"\x8b");
        let (seq, base) = client.reserve(Some(CALLER));
        let base = base.expect("request only");
        assert_eq!(base.seq, compressed);
        assert_eq!(base.body, REQUEST);
        assert!(base.reply.is_empty());
        client.begin(seq, Bytes::from_static(b"next"));
        client.observe(RESPONSE);
        let (_, anchor) = socket(&history).reserve(Some(CALLER));
        let anchor = anchor.expect("normal reply capture resumed");
        assert_eq!(anchor.seq, seq);
        assert_eq!(anchor.reply, &b"{}"[..]);
    }

    #[test]
    fn ambiguous_or_surplus_replies_and_pipelined_skips_cannot_shift_receipts() {
        for reply in [
            b"HTTP/1.1 429 Busy\r\nContent-Length: 0\r\n\r\nextra".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
        ] {
            let history = History::default();
            let client = socket(&history);
            start(&client, CALLER);
            client.observe(reply);
            assert_eq!(client.reserve(Some(CALLER)).0, 0);
            start(&socket(&history), CALLER);
        }
        let client = socket(&History::default());
        client.plain(false);
        client.observe(&RESPONSE[..RESPONSE.len() - 1]);
        assert_eq!(client.reserve(Some(CALLER)).0, 0);
        client.begin(0, Bytes::from_static(REQUEST));
        client.observe(&RESPONSE[RESPONSE.len() - 1..]);
        client.observe(RESPONSE);
        assert_eq!(client.reserve(Some(CALLER)).0, 0);
    }

    #[test]
    fn invalid_responses_are_discarded_but_late_bytes_cannot_revoke_a_publication() {
        let history = History::default();
        let unsupported = socket(&history);
        start(&unsupported, CALLER);
        unsupported.observe(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n");
        let extra = socket(&history);
        let first = start(&extra, CALLER);
        extra.observe(RESPONSE);
        extra.observe(b"extra");
        assert_eq!(extra.reserve(Some(CALLER)).0, 0);
        let old = socket(&history);
        let (seq, anchor) = old.reserve(Some(CALLER));
        assert_eq!(anchor.expect("valid first response").seq, first);
        old.begin(seq, Bytes::from_static(REQUEST));
        old.observe(RESPONSE);
        let fresh = socket(&history);
        let (current, anchor) = fresh.reserve(Some(CALLER));
        assert_eq!(anchor.expect("completed").seq, seq);
        fresh.begin(current, Bytes::from_static(REQUEST));
        old.observe(b"late");
        fresh.observe(RESPONSE);
        let (_, anchor) = fresh.reserve(Some(CALLER));
        assert_eq!(anchor.expect("unrelated late bytes ignored").seq, current);
    }

    #[test]
    fn surplus_read_boundaries_do_not_break_an_in_flight_reference() -> Result<()> {
        for coalesced in [true, false] {
            let history = History::default();
            let agent = socket(&history);
            agent.lookup(1, 0, Some(CALLER))?;
            agent.begin(1, Bytes::from_static(REQUEST));
            if coalesced {
                agent.observe(&[RESPONSE, b"extra"].concat());
            } else {
                agent.observe(RESPONSE);
                agent.observe(b"ex");
                agent.observe(b"tra");
            }
            let anchor = agent
                .lookup(9, 1, Some(CALLER))?
                .expect("confirmed before surplus");
            assert_eq!(anchor.reply, &b"{}"[..]);
            agent.begin(9, Bytes::from_static(REQUEST));
            agent.observe(RESPONSE);
            assert!(socket(&history).lookup(17, 9, Some(CALLER)).is_err());
        }
        Ok(())
    }

    #[test]
    fn malformed_chunk_or_trailer_cannot_rearm_on_the_next_response() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
            Transfer-Encoding: chunked\r\n\r\n";
        for broken in [
            b"1\r\nx!".as_slice(),
            b"0\r\nContent-Length: 4\r\n\r\n",
            b"0\r\nmalformed\r\n\r\n",
            b"1;=bad\r\n",
        ] {
            let agent = streaming(&History::default());
            agent.plain(false);
            assert_eq!(agent.observe(head), Span::RAW);
            assert_eq!(agent.observe(b"2\r\nab\r\n"), Span::new(Kind::Sse, 0..7));
            assert_eq!(agent.observe(broken), Span::RAW);
            agent.plain(false);
            assert_eq!(agent.observe(&[EVENTS, b"next"].concat()), Span::RAW);
        }
    }

    const EVENTS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
        Content-Length: 4\r\n\r\n";

    #[test]
    fn keepalive_scopes_stop_at_each_callers_reply_and_preserve_receipts() {
        let history = History::default();
        let client = streaming(&history);
        let first = start(&client, CALLER);
        assert_eq!(client.observe(EVENTS), Span::RAW);
        assert_eq!(client.observe(b"one"), Span::new(Kind::Sse, 0..3));
        assert_eq!(streaming(&history).reserve(Some(CALLER)).0, 0);
        assert_eq!(client.observe(b"!"), Span::new(Kind::Sse, 0..1));

        // A HEAD can advertise the same representation; the next response
        // starts at its own status line, not four bytes into that line.
        client.plain(true);
        assert_eq!(client.observe(EVENTS), Span::RAW);
        client.begin(0, Bytes::new());
        let next = [EVENTS, b"two?"].concat();
        assert_eq!(
            client.observe(&next),
            Span::new(Kind::Sse, EVENTS.len()..next.len())
        );
        let other = [2; 32];
        let second = start(&client, other);
        let wire = [EVENTS, b"last", EVENTS, b"leak"].concat();
        assert_eq!(
            client.observe(&wire),
            Span::new(Kind::Sse, EVENTS.len()..next.len())
        );
        assert_eq!(client.observe(&next), Span::RAW);
        assert_eq!(client.reserve(Some(CALLER)).0, 0);
        for (caller, seq, reply) in [(CALLER, first, "one!"), (other, second, "last")] {
            let (_, base) = streaming(&history).reserve(Some(caller));
            let base = base.expect("only the caller's exact first response was published");
            assert_eq!(base.seq, seq);
            assert_eq!(base.reply, reply);
        }
    }

    #[test]
    fn superseded_before_or_during_reply_never_promotes_or_publishes() -> Result<()> {
        let history = History::default();
        let late = streaming(&history);
        late.lookup(1, 0, Some(CALLER))?;
        let active = streaming(&history);
        active.lookup(9, 0, Some(CALLER))?;
        active.begin(9, Bytes::from_static(REQUEST));
        assert_eq!(active.observe(&[EVENTS, b"a"].concat()).kind, Kind::Sse);
        let replacement = streaming(&history);
        replacement.lookup(17, 0, Some(CALLER))?;
        replacement.begin(17, Bytes::from_static(REQUEST));
        late.begin(1, Bytes::from_static(REQUEST));
        let wire = [EVENTS, b"body"].concat();
        assert_eq!(late.observe(&wire), Span::RAW);
        assert_eq!(active.observe(b"bcd"), Span::RAW);
        assert_eq!(replacement.observe(&wire).kind, Kind::Sse);
        let anchor = streaming(&history)
            .lookup(25, 17, Some(CALLER))?
            .expect("replacement published");
        assert_eq!(anchor.reply, "body");
        Ok(())
    }

    const GET: &str = "GET /ws HTTP/1.1\r\nHost: example.invalid\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    const PMD: &str = "Sec-WebSocket-Extensions: permessage-deflate\r\n";
    const PMD_RESET: &str =
        "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n";

    #[test]
    fn switch_at_every_split_keeps_coalesced_frames_and_later_controls_in_scope() {
        let frames = b"\x89\x00\x81\x02ok";
        for (extension, kind, masked) in [
            ("", Kind::Ws, false),
            (PMD, Kind::Pmd, false),
            (PMD_RESET, Kind::Pmd, true),
        ] {
            let request = format!("{GET}{extension}\r\n");
            let head = format!("{SWITCH}{extension}\r\n");
            let wire = [head.as_bytes(), frames].concat();
            for split in 0..=wire.len() {
                let agent = streaming(&History::default());
                agent.raw(request.as_bytes());
                assert!(!agent.allows_masked());
                assert_eq!(
                    agent.observe(&wire[..split]),
                    Span::new(kind, head.len()..split)
                );
                assert_eq!(agent.allows_masked(), masked && split >= head.len());
                agent.raw(b"\x89\x80mask");
                assert_eq!(
                    agent.observe(&wire[split..]),
                    Span::new(kind, head.len().saturating_sub(split)..wire.len() - split),
                );
                assert_eq!(agent.allows_masked(), masked);
                agent.websocket();
                agent.raw(b"\x8a\x80mask");
                assert_eq!(agent.observe(frames), Span::new(kind, 0..frames.len()));
                assert_eq!(agent.allows_masked(), masked);
            }
        }
    }

    #[test]
    fn disabled_http_can_verify_masked_uploads_but_never_promote_replies() -> Result<()> {
        let history = History::default();
        let failed = streaming(&history);
        failed.plain(false);
        let unsupported = b"HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n";
        assert_eq!(failed.observe(unsupported), Span::RAW);

        let superseded = streaming(&history);
        superseded.lookup(1, 0, Some(CALLER))?;
        superseded.begin(1, Bytes::from_static(REQUEST));
        let replacement = streaming(&history);
        replacement.lookup(9, 0, Some(CALLER))?;
        assert_eq!(superseded.observe(RESPONSE), Span::RAW);

        let request = format!("{GET}{PMD_RESET}\r\n");
        let reply = format!("{SWITCH}{PMD_RESET}\r\nframes");
        for agent in [failed, superseded] {
            assert_eq!(agent.observe(reply.as_bytes()), Span::RAW);
            agent.raw(request.as_bytes());
            assert!(!agent.allows_masked());
            assert_eq!(agent.observe(SWITCH.as_bytes()), Span::RAW);
            assert!(!agent.allows_masked());
            agent.raw(b"\x89\x80mask");
            assert_eq!(agent.observe(&reply.as_bytes()[SWITCH.len()..]), Span::RAW);
            assert!(agent.allows_masked());
            agent.websocket();
            agent.raw(format!("{GET}\r\n").as_bytes());
            assert!(agent.allows_masked());
            assert_eq!(agent.observe(b"more frames"), Span::RAW);
            assert!(!replacement.allows_masked());
        }
        Ok(())
    }

    #[test]
    fn unscoped_websocket_stops_http_publication_and_pending_switches() -> Result<()> {
        for agent in [socket(&History::default()), streaming(&History::default())] {
            agent.lookup(1, 0, Some(CALLER))?;
            agent.begin(1, Bytes::from_static(REQUEST));
            let (prefix, end) = RESPONSE.split_at(RESPONSE.len() - 1);
            agent.observe(prefix);
            agent.websocket();
            assert_eq!(agent.observe(end), Span::RAW);
            assert!(
                streaming(&agent.history)
                    .lookup(9, 1, Some(CALLER))
                    .is_err()
            );
        }
        let agent = streaming(&History::default());
        agent.raw(format!("{GET}\r\n").as_bytes());
        assert_eq!(agent.observe(SWITCH.as_bytes()), Span::RAW);
        agent.websocket();
        assert_eq!(agent.observe(b"\r\nframes"), Span::RAW);
        assert_eq!(agent.observe(b"more frames"), Span::RAW);
        Ok(())
    }

    #[test]
    fn raw_streams_cannot_resynchronize_on_upgrade_like_bytes() {
        let request = format!("{GET}\r\n");
        let accepted = format!("{SWITCH}\r\nframes");
        let retry = format!("{GET}{PMD_RESET}\r\n");
        let reset = format!("{SWITCH}{PMD_RESET}\r\nframes");
        for reply in [
            format!("{SWITCH}{PMD}\r\nframes"),
            format!("{SWITCH}Sec-WebSocket-Extensions: unknown\r\n\r\nframes"),
            format!("{SWITCH}Set-Cookie: a=b\r\n\r\nframes"),
            accepted.replace("s3pP", "xxxx"),
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned(),
        ] {
            let agent = streaming(&History::default());
            agent.raw(request.as_bytes());
            assert_eq!(agent.observe(reply.as_bytes()), Span::RAW);
            agent.raw(request.as_bytes());
            assert_eq!(agent.observe(accepted.as_bytes()), Span::RAW);
            agent.raw(retry.as_bytes());
            assert_eq!(agent.observe(reset.as_bytes()), Span::RAW);
            assert!(!agent.allows_masked());
        }
        for agent in [socket(&History::default()), streaming(&History::default())] {
            agent.raw(GET.as_bytes());
            agent.raw(b"\r\n");
            agent.raw(request.as_bytes());
            assert_eq!(agent.observe(accepted.as_bytes()), Span::RAW);
            agent.raw(retry.as_bytes());
            assert_eq!(agent.observe(reset.as_bytes()), Span::RAW);
            assert!(!agent.allows_masked());
        }
        let v2 = socket(&History::default());
        v2.raw(request.as_bytes());
        assert_eq!(v2.observe(accepted.as_bytes()), Span::RAW);
        let pipelined = streaming(&History::default());
        pipelined.plain(false);
        pipelined.raw(request.as_bytes());
        assert_eq!(pipelined.observe(accepted.as_bytes()), Span::RAW);
    }
}
