use std::collections::{HashSet, VecDeque};

use tokio::sync::Semaphore;

use super::{Admission, DeltaMode, DeltaSession, HISTORY_LIMIT, STREAM_LIMIT};

const MODEL_STREAMS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Slot {
    Closed,
    Fresh,
    Resident(usize),
}

impl Slot {
    fn active(self) -> usize {
        match self {
            Self::Resident(active) => active,
            Self::Closed | Self::Fresh => 0,
        }
    }

    fn resident(self) -> bool {
        matches!(self, Self::Resident(_))
    }
}

type State = [Slot; 2];
const INITIAL: State = [Slot::Fresh; 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Admit(usize),
    Release(usize),
    CloseFirst,
}

const EVENTS: [Event; 5] = [
    Event::Admit(0),
    Event::Admit(1),
    Event::Release(0),
    Event::Release(1),
    Event::CloseFirst,
];

fn usage(state: State) -> (usize, usize) {
    (
        state.into_iter().map(Slot::active).sum(),
        state.into_iter().filter(|slot| slot.resident()).count(),
    )
}

fn next(mut state: State, event: Event, history_limit: usize) -> Option<State> {
    match event {
        Event::Admit(i) if state[i] != Slot::Closed => {
            let (streams, residents) = usage(state);
            if streams < MODEL_STREAMS && (state[i].resident() || residents < history_limit) {
                state[i] = Slot::Resident(state[i].active() + 1);
            }
        }
        Event::Release(i) if state[i].active() > 0 => {
            state[i] = Slot::Resident(state[i].active() - 1);
        }
        Event::CloseFirst if state[0] != Slot::Closed && state[0].active() == 0 => {
            state[0] = Slot::Closed;
        }
        _ => return None,
    }
    Some(state)
}

struct Limits {
    streams: Semaphore,
    histories: Semaphore,
    history_limit: usize,
}

impl Limits {
    fn check(&self, state: State, trace: &[Event]) {
        let (streams, residents) = usage(state);
        assert_eq!(
            (
                self.streams.available_permits(),
                self.histories.available_permits(),
            ),
            (MODEL_STREAMS - streams, self.history_limit - residents),
            "free stream/history permits after {trace:?} (history limit {})",
            self.history_limit
        );
    }

    fn drive<'session, 'limits>(
        &'limits self,
        session: &'session DeltaSession<'limits>,
        held: &mut Vec<Admission<'session>>,
        event: Event,
        expected: Slot,
        trace: &[Event],
    ) {
        match event {
            Event::Admit(_) => {
                let admission = session.admit(&self.streams, &self.histories);
                let mode = if expected.active() > held.len() {
                    DeltaMode::Compressed
                } else {
                    DeltaMode::Plain
                };
                assert_eq!(admission.mode(), mode, "mode after {trace:?}");
                if let Admission::Compressed { history, .. } = &admission {
                    let resident = session
                        .resident
                        .get()
                        .expect("compressed stream has history");
                    assert!(
                        std::ptr::eq(*history, &raw const resident.history),
                        "session history after {trace:?} (history limit {})",
                        self.history_limit
                    );
                    held.push(admission);
                }
            }
            Event::Release(_) => drop(held.pop().expect("release has a holder")),
            Event::CloseFirst => unreachable!("close runs outside the borrow scope"),
        }
        assert_eq!(held.len(), expected.active(), "holders after {trace:?}");
        assert_eq!(
            session.resident.get().is_some(),
            expected.resident(),
            "resident after {trace:?}"
        );
    }
}

fn replay(history_limit: usize, trace: &[Event]) {
    let limits = Limits {
        streams: Semaphore::new(MODEL_STREAMS),
        histories: Semaphore::new(history_limit),
        history_limit,
    };
    let mut state = INITIAL;
    let second = DeltaSession::default();
    let mut second_held = Vec::new();
    let close = trace
        .iter()
        .position(|&event| event == Event::CloseFirst)
        .unwrap_or(trace.len());
    {
        let first = DeltaSession::default();
        let mut first_held = Vec::new();
        for (index, &event) in trace[..close].iter().enumerate() {
            let prefix = &trace[..=index];
            state = next(state, event, history_limit).unwrap();
            match event {
                Event::Admit(0) | Event::Release(0) => {
                    limits.drive(&first, &mut first_held, event, state[0], prefix);
                }
                _ => limits.drive(&second, &mut second_held, event, state[1], prefix),
            }
            limits.check(state, prefix);
        }
    }
    // The first owner is gone, but the second owner and any holders survive.
    let after_close = (close + 1).min(trace.len());
    state[0] = Slot::Closed;
    limits.check(state, &trace[..after_close]);
    for (index, &event) in trace.iter().enumerate().skip(after_close) {
        let prefix = &trace[..=index];
        state = next(state, event, history_limit).unwrap();
        limits.drive(&second, &mut second_held, event, state[1], prefix);
        limits.check(state, prefix);
    }
    drop(second_held);
    drop(second);
    limits.check([Slot::Closed; 2], trace);
}

#[test]
fn admission_model_reaches_fixed_point() {
    // Two initially fresh sessions, two stream permits, one or two history permits.
    // Admit is enabled on open sessions; release needs a live compressed holder;
    // close needs no holder. Slots are symmetric until the first close, so only
    // slot 0 closes as an event. No reopen; the final owner is dropped at teardown.
    // Holders in a slot are interchangeable; Plain is permitless and leaves no
    // state, so drop it after each attempt (the boundary cases also keep it live).
    // Events are whole calls, not synchronized interior steps of OnceLock init.
    // BFS replays the shortest representative of every source plus each enabled edge.
    for (history_limit, expected) in [(1, (11, 29)), (2, (17, 50))] {
        let mut visited = HashSet::from([INITIAL]);
        let mut queue = VecDeque::from([(INITIAL, Vec::new())]);
        let mut edges = 0;
        while let Some((state, trace)) = queue.pop_front() {
            for event in EVENTS {
                let Some(target) = next(state, event, history_limit) else {
                    continue;
                };
                let mut extended = trace.clone();
                extended.push(event);
                replay(history_limit, &extended);
                edges += 1;
                if visited.insert(target) {
                    queue.push_back((target, extended));
                }
            }
        }
        assert_eq!(
            (visited.len(), edges),
            expected,
            "history limit {history_limit}"
        );
        eprintln!(
            "delta admission (2 streams, {history_limit} histories): {} states, {edges} edges",
            visited.len()
        );
    }
}

#[test]
fn resident_limit_at_seven_eight_and_nine() {
    // No retained streams: only resident pressure can select Plain.
    let streams = Semaphore::new(STREAM_LIMIT);
    let histories = Semaphore::new(HISTORY_LIMIT);
    let mut residents = Vec::with_capacity(HISTORY_LIMIT);
    for occupied in 1..=8 {
        let session = DeltaSession::default();
        assert_eq!(
            session.admit(&streams, &histories).mode(),
            DeltaMode::Compressed,
            "resident {occupied}"
        );
        residents.push(session);
        assert_eq!(histories.available_permits(), HISTORY_LIMIT - occupied);
        assert_eq!(streams.available_permits(), STREAM_LIMIT);
    }

    let next = DeltaSession::default();
    let plain = next.admit(&streams, &histories);
    assert_eq!(plain.mode(), DeltaMode::Plain, "resident 9");
    assert_eq!(streams.available_permits(), STREAM_LIMIT);
    assert_eq!(histories.available_permits(), 0);
    drop(residents.pop().unwrap());
    assert_eq!(histories.available_permits(), 1);
    let retry = next.admit(&streams, &histories);
    assert_eq!(retry.mode(), DeltaMode::Compressed);
    assert_eq!(
        plain.mode(),
        DeltaMode::Plain,
        "existing stream stays Plain"
    );
    assert_eq!(histories.available_permits(), 0);

    drop((plain, retry));
    drop((next, residents));
    assert_eq!(streams.available_permits(), STREAM_LIMIT);
    assert_eq!(histories.available_permits(), HISTORY_LIMIT);
}

#[test]
fn stream_limit_at_sixty_three_sixty_four_and_sixty_five() {
    // One resident owns all the initial streams: only stream pressure selects Plain.
    let streams = Semaphore::new(STREAM_LIMIT);
    let histories = Semaphore::new(HISTORY_LIMIT);
    let first = DeltaSession::default();
    let next = DeltaSession::default();
    let mut held = Vec::with_capacity(STREAM_LIMIT);
    for occupied in 1..=64 {
        let admission = first.admit(&streams, &histories);
        assert_eq!(admission.mode(), DeltaMode::Compressed, "stream {occupied}");
        held.push(admission);
        assert_eq!(streams.available_permits(), STREAM_LIMIT - occupied);
        assert_eq!(histories.available_permits(), HISTORY_LIMIT - 1);
    }

    let plain = next.admit(&streams, &histories);
    assert_eq!(plain.mode(), DeltaMode::Plain, "stream 65");
    assert_eq!(streams.available_permits(), 0);
    assert_eq!(histories.available_permits(), HISTORY_LIMIT - 1);
    drop(held.pop().unwrap());
    assert_eq!(streams.available_permits(), 1);
    let retry = next.admit(&streams, &histories);
    assert_eq!(retry.mode(), DeltaMode::Compressed);
    assert_eq!(
        plain.mode(),
        DeltaMode::Plain,
        "existing stream stays Plain"
    );
    assert_eq!(streams.available_permits(), 0);
    assert_eq!(histories.available_permits(), HISTORY_LIMIT - 2);

    drop((held, plain, retry));
    assert_eq!(streams.available_permits(), STREAM_LIMIT);
    assert_eq!(histories.available_permits(), HISTORY_LIMIT - 2);
    drop((first, next));
    assert_eq!(histories.available_permits(), HISTORY_LIMIT);
}
