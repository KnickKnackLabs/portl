//! One v3 connection and destination. Receipts 1/A and 2/B start warm; six
//! other real reservations stay busy. Thus A, B and newcomer C can contend,
//! evict, or reuse a vacancy without enumerating unrelated slot permutations.
//! Two sockets each get one request attempt (at most two new generations,
//! from 9,17 and 10,18). No generation renaming or socket symmetry. The BFS
//! interleaves the following whole calls to a fixed point, including close
//! at any stage and server bytes before, during or after the attempt:
//! - Start with plain(false), bypass or one reserve (anonymous, A, B or C).
//!   Even after interference the encoder may begin its assigned sequence
//!   (including zero) or fall back to plain(false). Bypass can interrupt it.
//! - Non-idle streams also admit pipeline probes: reserve(A), bypass and
//!   plain(false) (during encoding, plain is always the fallback decision).
//!   No second idle reserve/request, HEAD, repeated or mismatched begin.
//! - Read a two-byte SSE success whole or split before its last byte, or
//!   a zero-length 429 whole, each with or without coalesced surplus; also
//!   try a malformed length. Other bytes/splits, empty reads, general HTTP
//!   framing, intra-call races, upgrades, `WebSocket`s and agent replay are
//!   excluded. We check spans, reservations, stream phase/pins and all eight
//!   slots, ignoring vacant watermarks, post-publication `based` bits, parser
//!   internals and the opaque flag beyond bypass itself. Separate tests below
//!   cover capacity and sequence exhaustion.

use std::collections::{HashSet, VecDeque};

use super::{Anchor, Bytes, Exchange, History, Key, Kind, Slot, Span, Stream, Version};
use Client::{
    Closed, Denied, DeniedDisabled, DeniedSurplus, Disabled, Done, Encoding, Fresh, Interrupted,
    Reading, Surplus,
};
use Event::{
    Begin, Bypass, Close, Extra, Finish, Invalid, Partial, Pipeline, Plain, Reject, RejectExtra,
    Reserve,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Id {
    caller: u8,
    seq: u8,
}

impl Id {
    fn lane(self) -> usize {
        usize::from((self.seq - 1) % 8)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Grant {
    id: Id,
    prior: Option<Id>,
}

impl Grant {
    fn base(self) -> Option<Id> {
        self.prior.filter(|old| old.caller == self.id.caller)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Client {
    Fresh,
    Denied,
    DeniedSurplus, // sequence zero still awaits the encoder's decision
    DeniedDisabled,
    Encoding(Grant),
    Interrupted(Grant),           // correlation lost before the encoder's decision
    Reading(Option<Grant>, bool), // None skips a reply; true consumed the prefix
    Done,
    Surplus,
    Disabled(Option<Grant>), // uncertain delivery of a reference pins its lane
    Closed,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Reserve(u8), // 0 anonymous, 1=A, 2=B, 9=C
    Begin,
    Plain,
    Bypass,
    Pipeline,
    Partial,
    Finish, // also unsolicited, early or late bytes when not reading
    Extra,  // complete with coalesced surplus
    Reject,
    RejectExtra,
    Invalid,
    Close,
}

type Step = (usize, Event);

impl Client {
    // Permit bypass even during encoding to check the Exchange boundary, not
    // just today's serial uploader. A later plain upload is not a rollback.
    fn events(self) -> &'static [Event] {
        match self {
            Fresh => &[
                Reserve(0),
                Reserve(1),
                Reserve(2),
                Reserve(9),
                Plain,
                Bypass,
                Finish,
                Close,
            ],
            Denied => &[Begin, Plain, Bypass, Finish, Close],
            DeniedSurplus | DeniedDisabled | Encoding(_) | Interrupted(_) => {
                &[Begin, Plain, Bypass, Finish, Pipeline, Close]
            }
            Reading(_, false) => &[
                Partial,
                Finish,
                Extra,
                Reject,
                RejectExtra,
                Invalid,
                Pipeline,
                Plain,
                Bypass,
                Close,
            ],
            Reading(_, true) => &[Finish, Extra, Pipeline, Plain, Bypass, Close],
            Done => &[Finish, Close],
            Surplus | Disabled(_) => &[Finish, Pipeline, Plain, Bypass, Close],
            Closed => &[],
        }
    }

    fn lease(self) -> Option<Grant> {
        match self {
            Encoding(g) => Some(g),
            Interrupted(g) if g.prior.is_some() => Some(g),
            Reading(g, _) | Disabled(g) => g,
            _ => None,
        }
    }

    fn disable(self) -> Self {
        match self {
            Denied | DeniedSurplus | DeniedDisabled => DeniedDisabled,
            Encoding(g) | Interrupted(g) => Interrupted(g),
            _ => Disabled(self.lease().filter(|g| g.base().is_some())),
        }
    }
}

// Receipts are a ledger, not snapshots of production slots. Lending a lane
// hides its receipt from *both* callers without deleting it. Only Begin spends
// it, even if no byte ultimately arrives; only a complete success creates one.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Model {
    receipts: [Option<Id>; 2],
    clients: [Client; 2],
    issued: u8,
}

const INITIAL: Model = Model {
    receipts: [
        Some(Id { caller: 1, seq: 1 }),
        Some(Id { caller: 2, seq: 2 }),
    ],
    clients: [Fresh; 2],
    issued: 8,
};

impl Model {
    fn grant(&mut self, caller: u8) -> Option<Grant> {
        let loans = self.clients.map(Client::lease);
        if caller == 0 || loans.iter().flatten().any(|g| g.id.caller == caller) {
            return None;
        }
        // A caller with a receipt may use only its home, even when hidden.
        // Otherwise prefer vacant over oldest; at most one vacancy is possible
        // before the second attempt. The two issuance series never wrap.
        let home = self
            .receipts
            .iter()
            .position(|r| r.is_some_and(|id| id.caller == caller));
        let lane = (0..2)
            .filter(|&i| home.is_none_or(|h| h == i))
            .filter(|&i| !loans.iter().flatten().any(|g| g.id.lane() == i))
            .min_by_key(|&i| self.receipts[i].map(|id| id.seq))?;
        let seq = [[9, 17], [10, 18]][lane]
            .into_iter()
            .find(|&n| n > self.issued)
            .expect("at most two grants");
        self.issued = seq;
        Some(Grant {
            id: Id { caller, seq },
            prior: self.receipts[lane],
        })
    }

    fn advance(&mut self, (i, event): Step) {
        let client = self.clients[i];
        self.clients[i] = match event {
            Reserve(caller) => self.grant(caller).map_or(Denied, Encoding),
            Begin | Plain if matches!(client, DeniedSurplus | DeniedDisabled) => Disabled(None),
            Begin => {
                if let Some(g) = client.lease() {
                    self.receipts[g.id.lane()] = None;
                }
                if matches!(client, Interrupted(_)) {
                    Reading(client.lease(), false).disable()
                } else {
                    Reading(client.lease(), false)
                }
            }
            Plain if matches!(client, Fresh | Denied | Encoding(_)) => Reading(None, false),
            Plain if matches!(client, Interrupted(_)) => Disabled(None),
            Bypass | Plain | Pipeline | Invalid => client.disable(),
            Partial => Reading(client.lease(), true),
            Finish | Extra => match client {
                Reading(grant, _) => {
                    if let Some(g) = grant {
                        self.receipts[g.id.lane()] = Some(g.id);
                    }
                    if matches!(event, Extra) {
                        Surplus
                    } else {
                        Done
                    }
                }
                Fresh | Done | Surplus => Surplus,
                Denied | DeniedSurplus => DeniedSurplus,
                _ => client.disable(),
            },
            Reject => Done,
            RejectExtra => Surplus,
            Close => Closed,
        };
    }
}

const HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 2\r\n\r\n";
const END: usize = HEAD.len() + 2;

fn wire(seq: u8) -> [u8; END + 1] {
    let mut bytes = [0; END + 1];
    bytes[..HEAD.len()].copy_from_slice(HEAD);
    bytes[HEAD.len()..].copy_from_slice(&[b'R', seq, b'!']);
    bytes
}

fn socket(history: &History) -> Exchange {
    Exchange::new(history.clone(), "test", 8317, Version::V3)
}

fn check_key(key: Option<&Key>, id: Option<Id>, trace: &[Step]) {
    assert_eq!(
        key.map(|k| (k.host.as_ref(), k.port, k.scope)),
        id.map(|id| ("test", 8317, [id.caller; 32])),
        "{trace:?}"
    );
}

fn check_anchor(anchor: Option<&Anchor>, id: Option<Id>, trace: &[Step]) {
    let seq = id.map_or(0, |id| id.seq);
    let (body, reply) = ([b'Q', seq], [b'R', seq]);
    assert_eq!(
        anchor.map(|a| (a.seq, a.body.as_ref(), a.reply.as_ref())),
        id.map(|_| (u64::from(seq), body.as_slice(), reply.as_slice())),
        "{trace:?}"
    );
}

fn drive(
    socket: &mut Option<Exchange>,
    before: Client,
    after: Client,
    event: Event,
    trace: &[Step],
) {
    if matches!(event, Close) {
        *socket = None;
        return;
    }
    let exchange = socket.as_ref().expect("open socket");
    let seq = match before {
        Encoding(g) | Interrupted(g) | Reading(Some(g), _) => g.id.seq,
        _ => 0,
    };
    match event {
        Reserve(caller) => {
            let (actual, anchor) = exchange.reserve((caller != 0).then_some([caller; 32]));
            assert_eq!(
                actual,
                after.lease().map_or(0, |g| u64::from(g.id.seq)),
                "{trace:?}"
            );
            check_anchor(anchor.as_ref(), after.lease().and_then(Grant::base), trace);
        }
        Begin => exchange.begin(u64::from(seq), Bytes::copy_from_slice(&[b'Q', seq])),
        Plain => exchange.plain(false),
        Bypass => {
            exchange.bypass();
            assert!(exchange.state().opaque_upload, "{trace:?}");
        }
        Pipeline => assert!(
            matches!(exchange.reserve(Some([1; 32])), (0, None)),
            "{trace:?}"
        ),
        Partial | Finish | Extra => {
            let start = if matches!(before, Reading(_, true)) {
                END - 1
            } else {
                0
            };
            let end = END - usize::from(matches!(event, Partial));
            let bytes = wire(seq);
            let span = exchange.observe(&bytes[start..end + usize::from(matches!(event, Extra))]);
            let expected = if matches!(before, Reading(..)) {
                Span {
                    kind: Kind::Sse,
                    range: HEAD.len().saturating_sub(start)..end - start,
                }
            } else {
                Span::RAW
            };
            assert_eq!(span, expected, "{trace:?}");
        }
        Reject | RejectExtra | Invalid => {
            let bytes: &[u8] = match event {
                Reject => b"HTTP/1.1 429 Busy\r\nContent-Length: 0\r\n\r\n",
                RejectExtra => b"HTTP/1.1 429 Busy\r\nContent-Length: 0\r\n\r\nextra",
                _ => b"HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n",
            };
            assert_eq!(exchange.observe(bytes), Span::RAW, "{trace:?}");
        }
        Close => unreachable!(),
    }
}

fn check_stream(socket: Option<&Exchange>, client: Client, trace: &[Step]) {
    let Some(socket) = socket else {
        assert_eq!(client, Closed, "{trace:?}");
        return;
    };
    let state = socket.state();
    let matches = match (&state.stream, client) {
        (Stream::Idle, Fresh | Denied | Done)
        | (Stream::Skipping(_), Reading(None, _))
        | (Stream::Surplus, Surplus | DeniedSurplus) => true,
        (Stream::Reserved(seq), Encoding(g)) | (Stream::Pending(seq), Reading(Some(g), _)) => {
            *seq == u64::from(g.id.seq)
        }
        (Stream::Disabled(pin), DeniedDisabled | Interrupted(_) | Disabled(_)) => {
            *pin == client.lease().map(|g| u64::from(g.id.seq))
        }
        _ => false,
    };
    assert!(matches, "expected {client:?} after {trace:?}");
}

fn check_pool(history: &History, model: &Model, trace: &[Step]) {
    let pool = history.pool();
    assert_eq!(pool.last_issued, u64::from(model.issued), "{trace:?}");
    for n in 1..=8 {
        let slot = &pool.slots[usize::from(n % 8)];
        let lane = usize::from(n - 1);
        let owner = model
            .clients
            .into_iter()
            .find(|c| c.lease().is_some_and(|g| g.id.lane() == lane));
        let loan = owner.and_then(Client::lease);
        let prior = match owner {
            Some(Encoding(g) | Interrupted(g)) => g.prior,
            _ => None,
        };
        let published = loan.is_none() && lane < 2 && model.receipts[lane].is_some();
        let pending = matches!(owner, Some(Reading(..)));
        let id = if lane >= 2 {
            Some(Id { caller: n, seq: n })
        } else {
            loan.map(|g| g.id).or(model.receipts[lane])
        };
        check_key(slot.key.as_ref(), id, trace);
        check_key(slot.previous.as_ref().map(|p| &p.0), prior, trace);
        check_anchor(slot.previous.as_ref().map(|p| &p.1), prior, trace);
        if let Some(id) = id {
            assert_eq!(slot.seq, u64::from(id.seq), "{trace:?}");
        }
        let seq = id.map_or(0, |id| id.seq);
        let (body, reply) = ([b'Q', seq], [b'R', seq]);
        let expected: &[u8] = if pending || published { &body } else { &[] };
        assert_eq!(slot.body.as_ref(), expected, "{trace:?}");
        assert_eq!(
            slot.reply.as_deref(),
            published.then_some(reply.as_slice()),
            "{trace:?}"
        );
        assert_eq!(slot.response.is_some(), pending, "{trace:?}");
        if !published {
            assert_eq!(
                slot.based,
                loan.and_then(Grant::base).is_some(),
                "{trace:?}"
            );
        }
    }
}

// Restore only the two warm receipts between traces. The six live guards
// keep their original reservations; every edge checks those slots too.
fn restore(history: &History, warm: &[Slot; 2]) {
    let mut pool = history.pool();
    pool.last_issued = u64::from(INITIAL.issued);
    for (slot, receipt) in pool.slots[1..=2].iter_mut().zip(warm) {
        let key = receipt.key.as_ref().expect("warm receipt");
        *slot = Slot {
            seq: receipt.seq,
            key: Some(Key {
                host: std::sync::Arc::clone(&key.host),
                port: key.port,
                scope: key.scope,
            }),
            body: receipt.body.clone(),
            reply: receipt.reply.clone(),
            ..Slot::default()
        };
    }
}

fn replay(history: &History, trace: &[Step]) -> Model {
    let mut sockets = [Some(socket(history)), Some(socket(history))];
    let mut model = INITIAL;
    for &(i, event) in trace {
        let before = model.clients[i];
        model.advance((i, event));
        drive(&mut sockets[i], before, model.clients[i], event, trace);
    }
    for (socket, client) in sockets.iter().zip(model.clients) {
        check_stream(socket.as_ref(), client, trace);
    }
    check_pool(history, &model, trace);
    model
}

#[test]
fn competing_client_histories() {
    let history = History::default();
    let guards = [1, 2, 3, 4, 5, 6, 7, 8].map(|caller| {
        let exchange = socket(&history);
        let (seq, anchor) = exchange.reserve(Some([caller; 32]));
        assert_eq!(seq, u64::from(caller));
        assert!(anchor.is_none());
        if caller <= 2 {
            exchange.begin(seq, Bytes::copy_from_slice(&[b'Q', caller]));
            exchange.observe(&wire(caller)[..END]);
        }
        exchange
    });
    // Replay shortest prefixes into real exchanges. Check *every* outgoing
    // edge, including loops and edges returning to an already visited state.
    let initial = replay(&history, &[]);
    let warm = [1, 2].map(|i| std::mem::take(&mut history.pool().slots[i]));
    let mut seen = HashSet::from([initial]);
    let mut queue = VecDeque::from([(initial, Vec::new())]);
    let (mut edges, mut depth) = (0, 0);
    while let Some((model, mut trace)) = queue.pop_front() {
        depth = trace.len();
        for (i, client) in model.clients.into_iter().enumerate() {
            for &event in client.events() {
                trace.push((i, event));
                restore(&history, &warm);
                let next = replay(&history, &trace);
                edges += 1;
                if seen.insert(next) {
                    queue.push_back((next, trace.clone()));
                }
                trace.pop();
            }
        }
    }
    println!(
        "client: {} states, {edges} edges, max shortest depth {depth}",
        seen.len()
    );
    drop(guards);
}

#[test]
fn seven_eight_nine_prefer_vacancy_then_oldest_unpinned_generation() {
    let history = History::default();
    let seven = [1, 2, 3, 4, 5, 6, 7].map(|caller| {
        let exchange = socket(&history);
        let (seq, base) = exchange.reserve(Some([caller; 32]));
        assert_eq!(seq, u64::from(caller));
        assert!(base.is_none());
        exchange.begin(seq, Bytes::copy_from_slice(&[b'Q', caller]));
        exchange
    });
    seven[4].observe(&wire(5)[..END]);
    let eighth = socket(&history);
    assert!(matches!(eighth.reserve(Some([8; 32])), (8, None)));
    let renew = socket(&history);
    let (seq, base) = renew.reserve(Some([5; 32]));
    assert_eq!(seq, 13);
    check_anchor(base.as_ref(), Some(Id { caller: 5, seq: 5 }), &[]);
    let ninth = socket(&history);
    assert!(matches!(ninth.reserve(Some([9; 32])), (0, None)));
    drop(renew);
    // 3 completed later than 5, but was issued first. Protect *both* keys
    // until commit, then let the displaced caller contend for the other lane.
    seven[2].observe(&wire(3)[..END]);
    assert!(matches!(ninth.reserve(Some([9; 32])), (19, None)));
    let displaced = socket(&history);
    assert!(matches!(displaced.reserve(Some([3; 32])), (0, None)));
    ninth.begin(19, Bytes::from_static(b"new"));
    assert!(matches!(displaced.reserve(Some([3; 32])), (21, None)));
    drop(displaced);
    drop(ninth);
    assert!(matches!(
        socket(&history).reserve(Some([9; 32])),
        (27, None)
    ));
}

#[test]
fn exhaustion_does_not_wrap_or_recycle_a_cancelled_generation() {
    let history = History::default();
    history.pool().last_issued = u64::MAX - 2;
    let client = socket(&history);
    let (seq, base) = client.reserve(Some([1; 32]));
    assert_eq!(seq, u64::MAX - 1);
    assert!(base.is_none());
    client.begin(seq, Bytes::from_static(b"last receipt"));
    client.observe(&wire(1)[..END]);
    // One ID remains, but it cannot address the published lane.
    assert!(matches!(client.reserve(Some([1; 32])), (0, None)));
    assert!(matches!(client.reserve(Some([2; 32])), (u64::MAX, None)));
    drop(client);
    assert!(matches!(socket(&history).reserve(Some([3; 32])), (0, None)));
    assert_eq!(history.pool().last_issued, u64::MAX);
}
