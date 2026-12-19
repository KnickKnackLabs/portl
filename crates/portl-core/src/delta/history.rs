//! HTTP dictionaries belong to one authenticated connection, not one TCP socket.
//! Only the client knows the caller's scope. On the wire a generation names both
//! a slot and its exact contents; the agent also checks the TCP destination.

use std::mem;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;

use super::codec::Anchor;
use super::response::{Outcome, Response};

const SLOTS: usize = 8;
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
}

#[derive(PartialEq, Eq)]
struct Key {
    host: Arc<str>,
    port: u16,
    scope: Option<Scope>,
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
}

impl Slot {
    fn claim(&mut self, seq: u64, key: Key, reuse: bool) -> Option<Anchor> {
        let old = mem::replace(
            self,
            Self {
                seq,
                key: Some(key),
                ..Self::default()
            },
        );
        if !reuse {
            return None;
        }
        Some(Anchor {
            seq: old.seq,
            body: old.body,
            reply: old.reply?,
        })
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

    fn reserve(&mut self, key: Key) -> Option<(u64, Option<Anchor>)> {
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
        let anchor = self.slots[index(seq)].claim(seq, key, existing.is_some());
        Some((seq, anchor))
    }
}

impl History {
    fn pool(&self) -> MutexGuard<'_, Pool> {
        self.0.lock().expect("HTTP history mutex poisoned")
    }

    fn invalidate(&self, seq: u64) {
        if let Some(slot) = self.pool().current(seq) {
            slot.discard();
        }
    }
}

enum Stream {
    Idle,
    Reserved(u64),
    Pending(u64),
    // The client may already have sent a request referencing the valid first
    // response before it received the surplus. Decode it, but never track it.
    Surplus,
    Disabled,
}

pub(super) struct Exchange {
    history: History,
    host: Arc<str>,
    port: u16,
    // Always take this stream's lock before the pool, never the reverse. No
    // stream can block unrelated streams while parsing a response or doing I/O.
    stream: Mutex<Stream>,
}

impl Exchange {
    pub(super) fn new(history: History, host: &str, port: u16) -> Self {
        Self {
            history,
            host: Arc::from(host),
            port,
            stream: Mutex::new(Stream::Idle),
        }
    }

    fn key(&self, scope: Option<Scope>) -> Key {
        Key {
            host: Arc::clone(&self.host),
            port: self.port,
            scope,
        }
    }

    fn stream(&self) -> MutexGuard<'_, Stream> {
        self.stream.lock().expect("HTTP exchange mutex poisoned")
    }

    pub(super) fn reserve(&self, scope: Option<Scope>) -> (u64, Option<Anchor>) {
        let mut stream = self.stream();
        let Stream::Idle = *stream else {
            // Pipelining breaks the one-request/one-response correspondence.
            self.disable(&mut stream);
            return (0, None);
        };
        let Some(scope) = scope else {
            return (0, None);
        };
        let Some((seq, anchor)) = self.history.pool().reserve(self.key(Some(scope))) else {
            return (0, None);
        };
        *stream = Stream::Reserved(seq);
        (seq, anchor)
    }

    pub(super) fn lookup(&self, seq: u64, base: u64) -> Result<Option<Anchor>> {
        if seq == 0 {
            ensure!(base == 0, "untracked HTTP request cannot use a base");
            return Ok(None);
        }
        let mut stream = self.stream();
        if !matches!(*stream, Stream::Idle | Stream::Surplus) {
            bail!("unexpected HTTP history on untracked stream");
        }
        let key = self.key(None);
        let mut pool = self.history.pool();
        let slot = &mut pool.slots[index(seq)];
        // Other slots can arrive out of order on independent QUIC streams.
        ensure!(seq > slot.seq, "stale HTTP history generation");
        if base != 0 {
            ensure!(
                slot.seq == base && slot.key.as_ref() == Some(&key) && slot.reply.is_some(),
                "HTTP history base unavailable"
            );
        }
        // A fresh independent upload can supersede an abandoned writer before
        // the earlier TCP stream has observed its reset.
        let anchor = slot.claim(seq, key, base != 0);
        if matches!(*stream, Stream::Surplus) {
            slot.discard();
            *stream = Stream::Disabled;
        } else {
            *stream = Stream::Reserved(seq);
        }
        Ok(anchor)
    }

    pub(super) fn begin(&self, seq: u64, body: Bytes) {
        if seq == 0 {
            self.bypass();
            return;
        }
        let mut stream = self.stream();
        if !matches!(*stream, Stream::Reserved(current) if current == seq) {
            return;
        }
        let response = Response::new();
        let mut pool = self.history.pool();
        let Some(slot) = pool.current(seq) else {
            *stream = Stream::Disabled;
            return;
        };
        slot.body = body;
        slot.response = Some(response);
        *stream = Stream::Pending(seq);
    }

    fn disable(&self, stream: &mut Stream) {
        if let Stream::Reserved(seq) | Stream::Pending(seq) = *stream {
            self.history.invalidate(seq);
        }
        *stream = Stream::Disabled;
    }

    pub(super) fn bypass(&self) {
        self.disable(&mut self.stream());
    }

    pub(super) fn observe(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut stream = self.stream();
        let Stream::Pending(seq) = *stream else {
            if matches!(*stream, Stream::Idle | Stream::Surplus) {
                *stream = Stream::Surplus;
            } else {
                self.disable(&mut stream);
            }
            return;
        };

        // Move just the observer out while feeding. Supersession can still drop
        // the body immediately; recheck the generation before publishing anything.
        let response = self
            .history
            .pool()
            .current(seq)
            .and_then(|slot| slot.response.take());
        let Some(mut response) = response else {
            *stream = Stream::Disabled;
            return;
        };
        let outcome = response.feed(bytes);
        let mut pool = self.history.pool();
        let Some(slot) = pool.current(seq) else {
            *stream = Stream::Disabled;
            return;
        };
        match outcome {
            Outcome::Pending => slot.response = Some(response),
            Outcome::Complete(reply) => {
                // The agent observes before forwarding; receipt of the same end
                // on the client is therefore proof that the agent has this base.
                slot.reply = Some(reply);
                *stream = Stream::Idle;
            }
            Outcome::CompleteWithSurplus(reply) => {
                // Match two separate reads: publish the exact first response
                // and stop correlating subsequent requests on this stream.
                slot.reply = Some(reply);
                *stream = Stream::Surplus;
            }
            Outcome::Unsupported => {
                slot.discard();
                *stream = Stream::Disabled;
            }
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.bypass();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: Scope = [1; 32];
    const REQUEST: &[u8] = b"{\"first\":true}";
    const RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

    fn socket(history: &History) -> Exchange {
        Exchange::new(history.clone(), "localhost", 8317)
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
        assert!(server.lookup(seq, 0)?.is_none());
        server.begin(seq, Bytes::from_static(REQUEST));
        let (prefix, end) = RESPONSE.split_at(RESPONSE.len() - 1);
        server.observe(prefix);
        first.observe(prefix);
        assert!(socket(&agent).lookup(seq + 8, seq).is_err());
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
        let remote = peer.lookup(new_seq, seq)?.expect("agent saw the same end");
        assert_eq!(remote.body, base.body);
        assert_eq!(remote.reply, base.reply);
        assert!(socket(&History::default()).lookup(new_seq, seq).is_err());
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
        assert!(matches!(anonymous.reserve(Some(CALLER)), (0, None)));
        start(&socket(&history), [2; 32]);
        start(&Exchange::new(history.clone(), "other", 8317), CALLER);
        start(&Exchange::new(history, "localhost", 8318), CALLER);
        assert_eq!(first.reserve(Some(CALLER)).1.expect("same caller").seq, seq);
    }

    #[test]
    fn wrong_destination_slot_or_generation_does_not_consume_agent_base() -> Result<()> {
        let history = History::default();
        let first = socket(&history);
        first.lookup(1, 0)?;
        first.begin(1, Bytes::from_static(REQUEST));
        first.observe(RESPONSE);
        assert!(
            Exchange::new(history.clone(), "other", 8317)
                .lookup(9, 1)
                .is_err()
        );
        assert!(
            Exchange::new(history.clone(), "localhost", 8318)
                .lookup(9, 1)
                .is_err()
        );
        let next = socket(&history);
        assert!(next.lookup(0, 1).is_err());
        assert!(next.lookup(1, 0).is_err());
        assert!(next.lookup(10, 1).is_err());
        assert!(next.lookup(17, 9).is_err());
        assert_eq!(next.lookup(9, 1)?.expect("base retained").seq, 1);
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
    fn stale_begin_response_and_drop_cannot_overwrite_a_newer_writer() -> Result<()> {
        let history = History::default();
        let delayed = socket(&history);
        delayed.lookup(1, 0)?;
        let stale = socket(&history);
        stale.lookup(9, 0)?;
        stale.begin(9, Bytes::from_static(b"stale"));
        let abandoned = socket(&history);
        abandoned.lookup(17, 0)?;
        let current = socket(&history);
        current.lookup(25, 0)?;
        current.begin(25, Bytes::from_static(REQUEST));
        delayed.begin(1, Bytes::from_static(b"late"));
        stale.observe(RESPONSE);
        drop(abandoned);
        assert!(socket(&history).lookup(17, 0).is_err());
        current.observe(RESPONSE);
        let anchor = socket(&history).lookup(33, 25)?.expect("latest writer");
        assert_eq!(anchor.body, REQUEST);
        assert!(socket(&history).lookup(25, 0).is_err());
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
            agent.lookup(1, 0)?;
            agent.begin(1, Bytes::from_static(REQUEST));
            if coalesced {
                agent.observe(&[RESPONSE, b"extra"].concat());
            } else {
                agent.observe(RESPONSE);
                agent.observe(b"ex");
                agent.observe(b"tra");
            }
            let anchor = agent.lookup(9, 1)?.expect("confirmed before surplus");
            assert_eq!(anchor.reply, &b"{}"[..]);
            agent.begin(9, Bytes::from_static(REQUEST));
            agent.observe(RESPONSE);
            assert!(socket(&history).lookup(17, 9).is_err());
        }
        Ok(())
    }
}
