//! Exhaustive model of agent HTTP history: two streams of one authenticated
//! connection compete for one slot. Expectations follow the rules in this file,
//! never production decisions. Breadth-first search replays the shortest trace
//! to each state on a fresh `History` and applies one more event, comparing its
//! effect and the whole agent state; the first mismatch has a minimal trace.
//! Counts: `cargo test -p portl-core --lib history::agent_model -- --nocapture`.
//!
//! Domain, in three layouts (shared, B on another port, or B with another identity):
//! - streams A and B: V2 agent exchanges on one history;
//! - generations 1, 9 and 17: distinct, all in slot 1 of 8;
//! - tracked records `(seq, base)`: (1, 0) (9, 0) (9, 1) (17, 0) (17, 1) (17, 9);
//! - each writer sends its own request bytes and its server its own JSON 200,
//!   both naming stream and generation, observed as all but the final byte,
//!   then that byte.
//!
//! Initial state: both streams idle, slot 1 empty, nothing received. Enabled
//! per open stream, in the order `record::decode` and the reply pump call them:
//! - `lookup` while the decoder is free, then `begin` once per accepted lookup;
//! - a reply prefix while the server has none in flight, else its final byte;
//! - `drop` at any time: cancellation, a failed inflate or a closed socket.
//!
//! Reductions:
//! - A rejected lookup aborts its stream, so that edge must change nothing and
//!   has no successor: the teardown is the `drop` edge from the same state.
//! - Surplus and disabled streams never parse replies again: a reply in flight
//!   is forgotten there and later bytes are checked self-loops.
//! - Three generations never fill the replay window; see the boundary test.
//! - Each event is one whole call, so nothing interleaves inside `observe`.
//! - Excluded, covered by existing tests: untracked and plain records, raw and
//!   upgrade records, V3 spans, failed or surplus replies, other slots and the
//!   client's `reserve`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use super::{Bytes, Exchange, History, Key, SLOTS, Scope, Span, Stream, Version};

const HOST: &str = "localhost";
const PORT: u16 = 8317;
const OTHER_PORT: u16 = 8318;
const SLOT: usize = 1;
const WINDOW: usize = 64;
const CALLER: Scope = [1; 32];
// Distinct generations that all map to SLOT.
const GENERATIONS: [u64; 3] = [1, 9, 17];
const RECORDS: [(u64, u64); 6] = [(1, 0), (9, 0), (9, 1), (17, 0), (17, 1), (17, 9)];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Side {
    A,
    B,
}

impl Side {
    const BOTH: [Self; 2] = [Self::A, Self::B];

    fn at(self) -> usize {
        self as usize
    }
}

// A writer and the generation it names.
type Turn = (Side, u64);
type Published = (u64, Bytes, Bytes);
type KeyView = (Arc<str>, u16, Scope);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layout {
    Shared,
    OtherPort,
    OtherCaller,
}

impl Layout {
    fn port(self, side: Side) -> u16 {
        match (self, side) {
            (Self::OtherPort, Side::B) => OTHER_PORT,
            _ => PORT,
        }
    }

    fn scope(self, side: Side) -> Scope {
        match (self, side) {
            (Self::OtherCaller, Side::B) => [2; 32],
            _ => CALLER,
        }
    }

    fn same(self, left: Side, right: Side) -> bool {
        self == Self::Shared || left == right
    }

    fn key(self, side: Side) -> KeyView {
        (Arc::from(HOST), self.port(side), self.scope(side))
    }

    fn open(self, history: &History, side: Side) -> Exchange {
        Exchange::new(history.clone(), HOST, self.port(side), Version::V2)
    }
}

fn request((side, seq): Turn) -> Bytes {
    Bytes::from(format!("{{\"from\":\"{side:?}\",\"seq\":{seq}}}"))
}

fn reply((side, seq): Turn) -> Bytes {
    Bytes::from(format!("[\"{side:?} reply\",{seq}]"))
}

fn response(turn: Turn) -> Vec<u8> {
    let body = reply(turn);
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body);
    wire
}

fn in_slot(seq: u64) -> bool {
    seq % SLOTS as u64 == SLOT as u64
}

fn position(seq: u64) -> usize {
    GENERATIONS
        .iter()
        .position(|&known| known == seq)
        .expect("modeled generation")
}

#[derive(Clone, Copy)]
enum Event {
    Lookup(Side, u64, u64),
    Begin(Side, u64),
    // Server bytes: all but the final byte of the reply naming a generation.
    Prefix(Side, u64),
    // The final byte of that reply.
    End(Side, u64),
    Close(Side),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Lookup(side, seq, base) => write!(f, "{side:?} lookup({seq}, base {base})"),
            Self::Begin(side, seq) => write!(f, "{side:?} begin {seq}"),
            Self::Prefix(side, seq) => write!(f, "{side:?} reply {seq} prefix"),
            Self::End(side, seq) => write!(f, "{side:?} reply {seq} end"),
            Self::Close(side) => write!(f, "{side:?} drop"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
enum Flow {
    #[default]
    Idle,
    Reserved(u64),
    Pending(u64),
    Skipping,
    Surplus,
    Disabled,
    Closed,
    // Production states this agent model never predicts.
    Pinned(u64),
    Upgrade,
}

fn flow_of(stream: &Stream) -> Flow {
    match *stream {
        Stream::Idle => Flow::Idle,
        Stream::Reserved(seq) => Flow::Reserved(seq),
        Stream::Pending(seq) => Flow::Pending(seq),
        Stream::Skipping(_) => Flow::Skipping,
        Stream::Surplus => Flow::Surplus,
        Stream::Disabled(None) => Flow::Disabled,
        Stream::Disabled(Some(seq)) => Flow::Pinned(seq),
        Stream::Switching | Stream::Upgraded(_) => Flow::Upgrade,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
struct Peer {
    flow: Flow,
    // Accepted record still inflating: `begin` comes next, no other lookup.
    inflating: Option<u64>,
    // Latest accepted generation, echoed by this stream's server.
    latest: u64,
    // Generation of the reply whose final byte is still unsent.
    sent: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
struct Slot {
    // Newest claimed generation: a watermark that survives vacating.
    seq: u64,
    // Claimant; the layout determines its destination and caller identity.
    owner: Option<Side>,
    body: Option<Turn>,
    // The claimant's reply observer is installed.
    parsing: bool,
    reply: Option<Turn>,
}

fn publication(slot: Slot) -> Option<Published> {
    let (body, echoed) = slot.body.zip(slot.reply)?;
    Some((slot.seq, request(body), reply(echoed)))
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
struct Model {
    slot: Slot,
    // Received generations, indexed like GENERATIONS.
    received: [bool; 3],
    peers: [Peer; 2],
}

#[derive(PartialEq, Debug)]
enum Effect {
    Rejected,
    Accepted(Option<Published>),
    Begun,
    Observed(Span),
    Closed,
}

impl Model {
    fn enabled(&self) -> Vec<Event> {
        let mut events = Vec::new();
        for side in Side::BOTH {
            let peer = self.peers[side.at()];
            if peer.flow == Flow::Closed {
                continue;
            }
            match peer.inflating {
                None => events.extend(RECORDS.map(|(seq, base)| Event::Lookup(side, seq, base))),
                Some(seq) => events.push(Event::Begin(side, seq)),
            }
            events.push(match peer.sent {
                None => Event::Prefix(side, peer.latest),
                Some(seq) => Event::End(side, seq),
            });
            events.push(Event::Close(side));
        }
        events
    }

    fn step(mut self, layout: Layout, event: Event) -> (Effect, Option<Self>) {
        let effect = match event {
            Event::Lookup(side, seq, base) => self.lookup(layout, side, seq, base),
            Event::Begin(side, seq) => {
                self.begin(side, seq);
                Effect::Begun
            }
            Event::Prefix(side, seq) => {
                self.observe(side, seq, false);
                Effect::Observed(Span::RAW)
            }
            Event::End(side, seq) => {
                self.observe(side, seq, true);
                Effect::Observed(Span::RAW)
            }
            Event::Close(side) => {
                self.close(side);
                Effect::Closed
            }
        };
        // A rejected record aborts its stream: no successor of its own.
        let next = (effect != Effect::Rejected).then_some(self);
        (effect, next)
    }

    fn holds(&self, side: Side, seq: u64) -> bool {
        self.slot.owner == Some(side) && self.slot.seq == seq
    }

    // Keep the watermark: an older stream can still arrive late.
    fn vacate(&mut self) {
        self.slot = Slot {
            seq: self.slot.seq,
            ..Slot::default()
        };
    }

    fn lookup(&mut self, layout: Layout, side: Side, seq: u64, base: u64) -> Effect {
        let slot = self.slot;
        let at = position(seq);
        let peer = &mut self.peers[side.at()];
        // Only a stream between requests may start a correlated one.
        let surplus = match peer.flow {
            Flow::Idle => false,
            Flow::Surplus => true,
            _ => return Effect::Rejected,
        };
        // The newest receipt is usable only by the same caller and destination.
        let based = seq > slot.seq
            && base == slot.seq
            && slot.reply.is_some()
            && slot.owner.is_some_and(|owner| layout.same(owner, side));
        if (base != 0 && !based) || self.received[at] {
            return Effect::Rejected;
        }
        self.received[at] = true;
        peer.latest = seq;
        peer.inflating = Some(seq);
        // Surplus may follow a request the peer already based on the first
        // reply: decode it, but never correlate this stream again.
        peer.flow = if surplus {
            Flow::Disabled
        } else {
            Flow::Reserved(seq)
        };
        // An unseen older record decodes without touching the newer slot.
        if seq < slot.seq {
            return Effect::Accepted(None);
        }
        // A claim retires the publication; after surplus it is let go at once.
        self.slot = Slot {
            seq,
            owner: (!surplus).then_some(side),
            ..Slot::default()
        };
        Effect::Accepted(if base == 0 { None } else { publication(slot) })
    }

    fn begin(&mut self, side: Side, seq: u64) {
        let current = self.holds(side, seq);
        let peer = &mut self.peers[side.at()];
        peer.inflating = None;
        // Correlation was lost while inflating: nothing left to record.
        if peer.flow != Flow::Reserved(seq) {
            return;
        }
        if current {
            peer.flow = Flow::Pending(seq);
            self.slot.body = Some((side, seq));
            self.slot.parsing = true;
        } else {
            // Stale or superseded: consume exactly one reply, never publish it.
            peer.flow = Flow::Skipping;
        }
    }

    fn observe(&mut self, side: Side, seq: u64, end: bool) {
        let flow = self.peers[side.at()].flow;
        let next = match flow {
            // Bytes without a request: never correlate this stream again.
            Flow::Idle => Flow::Surplus,
            Flow::Pending(own) if self.holds(side, own) && self.slot.parsing => {
                if end {
                    self.slot.reply = Some((side, seq));
                    self.slot.parsing = false;
                    Flow::Idle
                } else {
                    flow
                }
            }
            // A reply before dispatch, or after a newer claim, may only void
            // this stream's own generation.
            Flow::Reserved(own) | Flow::Pending(own) => {
                if self.holds(side, own) {
                    self.vacate();
                }
                Flow::Disabled
            }
            Flow::Skipping if end => Flow::Idle,
            Flow::Skipping | Flow::Surplus | Flow::Disabled => flow,
            Flow::Closed | Flow::Pinned(_) | Flow::Upgrade => unreachable!("reply on {flow:?}"),
        };
        let peer = &mut self.peers[side.at()];
        peer.flow = next;
        // Surplus and disabled streams never parse a reply again.
        peer.sent = if end || matches!(next, Flow::Surplus | Flow::Disabled) {
            None
        } else {
            Some(seq)
        };
    }

    fn close(&mut self, side: Side) {
        if let Flow::Reserved(own) | Flow::Pending(own) = self.peers[side.at()].flow
            && self.holds(side, own)
        {
            self.vacate();
        }
        self.peers[side.at()] = Peer {
            flow: Flow::Closed,
            ..Peer::default()
        };
    }

    fn expected(&self, layout: Layout) -> Snapshot {
        let slot = self.slot;
        Snapshot {
            flows: self.peers.map(|peer| peer.flow),
            seq: slot.seq,
            key: slot.owner.map(|owner| layout.key(owner)),
            body: slot.body.map_or_else(Bytes::new, request),
            parsing: slot.parsing,
            reply: slot.reply.map(reply),
            tentative: false,
            window: GENERATIONS
                .into_iter()
                .zip(self.received)
                .filter_map(|(seq, received)| received.then_some(seq))
                .collect(),
            outside: false,
        }
    }
}

// Everything the agent history holds, compared after every edge.
#[derive(PartialEq, Debug)]
struct Snapshot {
    flows: [Flow; 2],
    seq: u64,
    key: Option<KeyView>,
    body: Bytes,
    parsing: bool,
    reply: Option<Bytes>,
    // Client-only eviction state; the agent must never set it.
    tentative: bool,
    window: Vec<u64>,
    // Any generation issued, claimed or received outside SLOT.
    outside: bool,
}

fn key_of(key: &Key) -> KeyView {
    (Arc::clone(&key.host), key.port, key.scope)
}

struct Real {
    layout: Layout,
    history: History,
    streams: [Option<Exchange>; 2],
}

impl Real {
    fn new(layout: Layout) -> Self {
        let history = History::default();
        let streams = Side::BOTH.map(|side| Some(layout.open(&history, side)));
        Self {
            layout,
            history,
            streams,
        }
    }

    fn stream(&self, side: Side) -> &Exchange {
        self.streams[side.at()]
            .as_ref()
            .expect("events only target open streams")
    }

    fn apply(&mut self, event: Event) -> Effect {
        match event {
            Event::Lookup(side, seq, base) => {
                match self
                    .stream(side)
                    .lookup(seq, base, Some(self.layout.scope(side)))
                {
                    Ok(anchor) => Effect::Accepted(anchor.map(|a| (a.seq, a.body, a.reply))),
                    Err(_) => Effect::Rejected,
                }
            }
            Event::Begin(side, seq) => {
                self.stream(side).begin(seq, request((side, seq)));
                Effect::Begun
            }
            Event::Prefix(side, seq) => {
                let wire = response((side, seq));
                Effect::Observed(self.stream(side).observe(&wire[..wire.len() - 1]))
            }
            Event::End(side, seq) => {
                let wire = response((side, seq));
                Effect::Observed(self.stream(side).observe(&wire[wire.len() - 1..]))
            }
            Event::Close(side) => {
                // Dropping the exchange runs the stream's teardown.
                self.streams[side.at()] = None;
                Effect::Closed
            }
        }
    }

    fn snapshot(&self) -> Snapshot {
        // Lock order: each stream before the pool, never both at once.
        let flows = Side::BOTH.map(|side| match &self.streams[side.at()] {
            Some(exchange) => flow_of(&exchange.state().stream),
            None => Flow::Closed,
        });
        let pool = self.history.pool();
        let untouched = |at: usize| pool.slots[at].seq == 0 && pool.received[at].is_empty();
        let outside = pool.last_issued != 0 || (0..SLOTS).any(|at| at != SLOT && !untouched(at));
        let slot = &pool.slots[SLOT];
        Snapshot {
            flows,
            seq: slot.seq,
            key: slot.key.as_ref().map(key_of),
            body: slot.body.clone(),
            parsing: slot.response.is_some(),
            reply: slot.reply.clone(),
            tentative: slot.previous.is_some() || slot.based,
            window: pool.received[SLOT].iter().copied().collect(),
            outside,
        }
    }
}

#[derive(Default, Debug)]
struct Counts {
    states: usize,
    edges: usize,
    rejected: usize,
    self_loops: usize,
    terminal: usize,
    max_depth: usize,
    replayed: usize,
    // Witnesses of the scenarios this model exists for, classified by the model.
    stale: usize,
    replays: usize,
    anchors: usize,
    foreign: usize,
    superseded: usize,
    cancelled: usize,
    published: usize,
}

impl Counts {
    fn note(&mut self, layout: Layout, before: &Model, event: Event, after: Option<&Model>) {
        let slot = before.slot;
        match (event, after) {
            (Event::Lookup(_, seq, base), Some(_)) => {
                self.stale += usize::from(seq < slot.seq);
                self.anchors += usize::from(base != 0);
            }
            (Event::Lookup(side, seq, base), None)
                if matches!(before.peers[side.at()].flow, Flow::Idle | Flow::Surplus) =>
            {
                let known = before.received[position(seq)];
                self.replays += usize::from(known && base == 0);
                // A valid base refused solely for a different port or caller.
                let based = slot.reply.is_some() && base == slot.seq && seq > slot.seq;
                let elsewhere = slot.owner.is_some_and(|owner| !layout.same(owner, side));
                self.foreign += usize::from(!known && based && elsewhere);
            }
            (Event::Begin(side, _), Some(after)) => {
                self.superseded += usize::from(after.peers[side.at()].flow == Flow::Skipping);
            }
            (Event::Prefix(side, _) | Event::End(side, _), Some(after)) => {
                let lost = matches!(before.peers[side.at()].flow, Flow::Pending(_))
                    && after.peers[side.at()].flow == Flow::Disabled;
                self.superseded += usize::from(lost);
                self.published += usize::from(slot.reply.is_none() && after.slot.reply.is_some());
            }
            (Event::Close(_), Some(after)) => {
                self.cancelled += usize::from(slot.owner.is_some() && after.slot.owner.is_none());
            }
            _ => {}
        }
    }
}

// Breadth first, so the first mismatch found has a shortest trace. Every edge
// replays its source state's trace on a fresh history: production state is
// never cloned or shared between edges.
fn explore(layout: Layout) -> Counts {
    let start = Model::default();
    let mut visited = HashSet::from([start]);
    let mut queue = VecDeque::from([(start, Vec::new())]);
    let mut counts = Counts::default();
    while let Some((model, trace)) = queue.pop_front() {
        counts.states += 1;
        counts.max_depth = counts.max_depth.max(trace.len());
        let events = model.enabled();
        counts.terminal += usize::from(events.is_empty());
        for event in events {
            let (want, next) = model.step(layout, event);
            let expected = next.unwrap_or(model).expected(layout);
            let mut real = Real::new(layout);
            for &past in &trace {
                real.apply(past);
            }
            let got = real.apply(event);
            let actual = real.snapshot();
            let path = || {
                let mut steps = trace.clone();
                steps.push(event);
                steps
            };
            assert!(
                got == want && actual == expected,
                "{layout:?}, shortest failing trace {:#?}\nmodel:  {want:?}\n        {expected:?}\nactual: {got:?}\n        {actual:?}",
                path()
            );
            counts.edges += 1;
            counts.replayed += trace.len() + 1;
            counts.note(layout, &model, event, next.as_ref());
            match next {
                None => counts.rejected += 1,
                Some(next) if next == model => counts.self_loops += 1,
                Some(next) => {
                    if visited.insert(next) {
                        queue.push_back((next, path()));
                    }
                }
            }
        }
    }
    counts
}

#[test]
fn two_streams_match_the_independent_model_on_every_reachable_edge() {
    assert!(GENERATIONS.into_iter().all(in_slot));
    for layout in [Layout::Shared, Layout::OtherPort, Layout::OtherCaller] {
        let counts = explore(layout);
        println!("agent history model, {layout:?}: {counts:?}");
        let witnesses = [
            counts.stale,
            counts.replays,
            counts.anchors,
            counts.superseded,
            counts.cancelled,
            counts.published,
            counts.terminal,
            counts.self_loops,
        ];
        assert!(witnesses.iter().all(|&n| n > 0), "{layout:?}: {counts:?}");
        assert_eq!(counts.foreign > 0, layout != Layout::Shared, "{counts:?}");
    }
}

// Newest published generation; every flood arrival is older, so stale.
const TOP: u64 = 8_000_001;
// Older than every arrival and never sent.
const LOW: u64 = 1;

// Distinct generations of SLOT with growing gaps: 32, 48, 64, ...
fn stale(k: u64) -> u64 {
    57 + 8 * k * (k + 3)
}

// Independent replay rule: refuse a seen generation and, once the window is
// full, one older than all it keeps; then keep only the newest generations.
fn admit(window: &mut BTreeSet<u64>, seq: u64) -> bool {
    let full = window.len() == WINDOW;
    if window.contains(&seq) || (full && window.first().is_some_and(|&oldest| seq < oldest)) {
        return false;
    }
    window.insert(seq);
    if window.len() > WINDOW {
        window.pop_first();
    }
    true
}

fn assert_window(history: &History, window: &BTreeSet<u64>) {
    let pool = history.pool();
    let kept = &pool.received[SLOT];
    assert!(kept.iter().eq(window), "kept {kept:?}, oracle {window:?}");
}

struct Flood {
    history: History,
    window: BTreeSet<u64>,
    evicted: Vec<u64>,
}

// A publishes TOP; then `distinct - 1` sparse stale generations arrive out of
// order on fresh streams. Production and the oracle must accept every one.
fn flood(distinct: usize) -> Flood {
    let history = History::default();
    let writer = Layout::Shared.open(&history, Side::A);
    assert!(
        writer
            .lookup(TOP, 0, Some(CALLER))
            .expect("unseen generation")
            .is_none()
    );
    writer.begin(TOP, request((Side::A, TOP)));
    writer.observe(&response((Side::A, TOP)));
    let mut window = BTreeSet::from([TOP]);
    let mut accepted = vec![TOP];
    // An odd stride permutes 0..span: k = 0, the oldest, arrives 62nd of 64.
    let span = WINDOW as u64;
    for seq in (0..).map(|i| stale((23 * i + 5) % span)).take(distinct - 1) {
        let stream = Layout::Shared.open(&history, Side::B);
        assert!(
            stream.lookup(seq, 0, Some(CALLER)).is_ok(),
            "{distinct}: arrival {seq}"
        );
        assert!(admit(&mut window, seq), "{distinct}: oracle refused {seq}");
        accepted.push(seq);
        assert_window(&history, &window);
    }
    let evicted = accepted
        .into_iter()
        .filter(|seq| !window.contains(seq))
        .collect();
    Flood {
        history,
        window,
        evicted,
    }
}

/// 63, 64 and 65 distinct generations in one slot (`REPLAY_WINDOW` is 64),
/// arriving sparse and out of order below a published generation. Beyond the
/// ascending gap test: below capacity even the oldest unseen generation is
/// accepted, an evicted generation is never accepted again, and accepted
/// stale generations never claim or revoke the newest publication.
#[test]
fn sparse_out_of_order_generations_at_the_replay_window_boundary() {
    let mut checked = 0_usize;
    for distinct in [63, 64, 65] {
        let full = distinct >= WINDOW;
        let setup = flood(distinct);
        assert_eq!(setup.evicted.len(), distinct.saturating_sub(WINDOW));
        let oldest = *setup.window.first().expect("TOP is kept");
        // (generation, accepted), stated independently of the oracle.
        let mut cases = vec![
            (LOW, !full),
            (oldest, false),
            (oldest + 8, true),
            (TOP, false),
        ];
        cases.extend(setup.evicted.iter().map(|&seq| (seq, false)));
        for (seq, accept) in cases {
            checked += 1;
            let mut fresh = flood(distinct);
            assert_eq!(
                admit(&mut fresh.window, seq),
                accept,
                "oracle, {distinct}: {seq}"
            );
            let stream = Layout::Shared.open(&fresh.history, Side::B);
            assert_eq!(
                stream.lookup(seq, 0, Some(CALLER)).is_ok(),
                accept,
                "{distinct}: {seq}"
            );
            assert_window(&fresh.history, &fresh.window);
            if accept {
                // Accepted below the newest generation: decoded, never claimed.
                assert!(matches!(stream.state().stream, Stream::Reserved(at) if at == seq));
            }
            // Neither the stale stream's teardown nor the flood revoked TOP.
            drop(stream);
            let next = Layout::Shared.open(&fresh.history, Side::A);
            let anchor = next
                .lookup(TOP + 8, TOP, Some(CALLER))
                .expect("newest publication kept");
            let anchor = anchor.expect("based lookup");
            let top = (Side::A, TOP);
            let want = (TOP, request(top), reply(top));
            assert_eq!((anchor.seq, anchor.body, anchor.reply), want);
        }
    }
    println!("replay window boundary: {checked} probes at 63, 64 and 65 distinct generations");
}
