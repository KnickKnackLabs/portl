//! Start unpolled with both directions open and empty. Poll (also a stall) or
//! cancel at every live state. After the first poll, also allow one event then
//! one poll. Each source offers 0..=2 distinct bytes, together or one at a time.
//! Data, EOF and read faults (`UnexpectedEof` or `NotConnected`) can arrive
//! even with bytes buffered behind a blocked sink. EOF promises no
//! length; a read fault must fail the bridge with only the credited prefix sent.
//! Each outstanding write can accept one byte, return zero, or fail with
//! `ConnectionReset` or `NotConnected`. After EOF and delivery, shutdown can
//! succeed or return `BrokenPipe` or `NotConnected`; only TCP shutdown tolerates
//! `NotConnected`.
//!
//! BFS merges equal prefix lengths, EOFs, shutdown replies and outcomes. Check
//! every edge from one representative per live state, not every hidden buffer
//! or executor state. No simultaneous grants, other error kinds, flush stalls
//! or faults, timing, wakeups or real TCP/QUIC behavior. We check endpoint drops
//! and both reset guards' completion signals, not the actual resets.

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::io::{self, ErrorKind as Kind};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::pump;

const DATA: [&[u8]; 2] = [b"ab", b"XY"];
type Reply = Result<(), Kind>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Upload,
    Download,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    Eof,
    Data(usize),
    ReadError(Kind),
    Write,
    WriteZero,
    WriteError(Kind),
    Shutdown(Reply),
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Poll,
    Cancel,
    Io(Direction, Grant),
}

fn steps() -> impl Iterator<Item = Step> {
    let grants = [
        Grant::Eof,
        Grant::Data(1),
        Grant::Data(2),
        Grant::ReadError(Kind::UnexpectedEof),
        Grant::ReadError(Kind::NotConnected),
        Grant::Write,
        Grant::WriteZero,
        Grant::WriteError(Kind::ConnectionReset),
        Grant::WriteError(Kind::NotConnected),
        Grant::Shutdown(Ok(())),
        Grant::Shutdown(Err(Kind::BrokenPipe)),
        Grant::Shutdown(Err(Kind::NotConnected)),
    ];
    let io = [Direction::Upload, Direction::Download]
        .into_iter()
        .flat_map(move |dir| grants.into_iter().map(move |grant| Step::Io(dir, grant)));
    [Step::Poll, Step::Cancel].into_iter().chain(io)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Flow {
    offered: usize,
    delivered: usize,
    eof: bool,
    shutdown: Option<Reply>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Status {
    #[default]
    New,
    Running,
    Cancelled,
    Failed(Kind),
    Complete,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Model {
    flows: [Flow; 2],
    status: Status,
}

impl Model {
    fn tcp_delivered(self) -> bool {
        matches!(
            self.flows[Direction::Download as usize].shutdown,
            Some(Ok(()) | Err(Kind::NotConnected))
        )
    }

    fn advance(mut self, step: Step) -> Option<Self> {
        match (self.status, step) {
            (Status::New | Status::Running, Step::Poll) => self.status = Status::Running,
            (Status::New | Status::Running, Step::Cancel) => self.status = Status::Cancelled,
            (Status::Running, Step::Io(dir, grant)) => {
                let flow = &mut self.flows[dir as usize];
                let drained = flow.offered == flow.delivered;
                match grant {
                    Grant::Eof if !flow.eof => flow.eof = true,
                    Grant::Data(n) if !flow.eof && flow.offered + n <= 2 => {
                        flow.offered += n;
                    }
                    Grant::ReadError(kind) if !flow.eof => self.status = Status::Failed(kind),
                    Grant::Write if !drained => flow.delivered += 1,
                    Grant::WriteZero if !drained => self.status = Status::Failed(Kind::WriteZero),
                    Grant::WriteError(kind) if !drained => self.status = Status::Failed(kind),
                    Grant::Shutdown(reply) if flow.eof && drained && flow.shutdown.is_none() => {
                        flow.shutdown = Some(reply);
                        // Only the local TCP write half may already be disconnected.
                        if let Err(kind) = reply
                            && !(dir == Direction::Download && kind == Kind::NotConnected)
                        {
                            self.status = Status::Failed(kind);
                        }
                    }
                    _ => return None,
                }
                if self.status == Status::Running && self.flows.iter().all(|f| f.shutdown.is_some())
                {
                    self.status = Status::Complete;
                }
            }
            _ => return None,
        }
        Some(self)
    }
}

// A readiness gate, not a second copy loop. EOF remains readable until seen.
#[derive(Default)]
struct Wire {
    source: &'static [u8],
    readable: usize,
    eof: bool,
    saw_eof: bool,
    credit: Option<Grant>,
    written: Vec<u8>,
    waiting: Option<u8>,
    short_write: bool,
    shutdown: Option<Poll<Reply>>,
}

struct Socket<'a> {
    wire: &'a RefCell<Wire>,
    drops: &'a Cell<u8>,
}

impl Drop for Socket<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

impl AsyncRead for Socket<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = self.wire.borrow_mut();
        if let Some(Grant::ReadError(kind)) = wire.credit {
            wire.credit = None;
            return Poll::Ready(Err(kind.into()));
        }
        if wire.readable > 0 {
            let n = wire.readable.min(buf.remaining());
            buf.put_slice(&wire.source[..n]);
            wire.source = &wire.source[n..];
            wire.readable -= n;
        } else if wire.eof {
            wire.saw_eof = true;
        } else {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Socket<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(&byte) = buf.first() else {
            return Poll::Ready(Ok(0));
        };
        let mut wire = self.wire.borrow_mut();
        wire.waiting = Some(byte);
        let result = match wire.credit {
            Some(Grant::Write) => {
                wire.written.push(byte);
                wire.waiting = None;
                wire.short_write |= buf.len() > 1;
                Ok(1)
            }
            Some(Grant::WriteZero) => Ok(0),
            Some(Grant::WriteError(kind)) => Err(kind.into()),
            _ => return Poll::Pending,
        };
        wire.credit = None;
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wire = self.wire.borrow_mut();
        let Some(Grant::Shutdown(reply)) = wire.credit else {
            wire.shutdown = Some(Poll::Pending);
            return Poll::Pending;
        };
        wire.credit = None;
        wire.shutdown = Some(Poll::Ready(reply));
        Poll::Ready(reply.map_err(io::Error::from))
    }
}

fn replay(trace: &[Step], expected: Model) -> bool {
    let wires = DATA.map(|source| {
        RefCell::new(Wire {
            source,
            ..Wire::default()
        })
    });
    let drops = Cell::new(0);
    let [up, down] = &wires;
    let socket = |wire| Socket {
        wire,
        drops: &drops,
    };
    let mut send = Some(socket(up));
    let mut delivered = false;
    let mut outcome = Poll::Pending;
    {
        let mut bridge = pin!(pump(
            socket(up),
            socket(down),
            socket(down),
            &mut send,
            &mut delivered,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for &step in trace {
            assert!(outcome.is_pending(), "early completion: {trace:?}");
            match step {
                Step::Cancel => break,
                Step::Poll => {}
                Step::Io(dir, grant) => {
                    let mut wire = wires[dir as usize].borrow_mut();
                    match grant {
                        Grant::Data(n) => wire.readable += n,
                        Grant::Eof => wire.eof = true,
                        other => wire.credit = Some(other),
                    }
                }
            }
            outcome = bridge.as_mut().poll(&mut cx).map_err(|err| {
                err.downcast_ref::<io::Error>()
                    .unwrap_or_else(|| panic!("{trace:?}: {err:#}"))
                    .kind()
            });
        }
    }
    let finished = expected.flows[Direction::Upload as usize].shutdown == Some(Ok(()));
    assert_eq!(send.is_none(), finished, "QUIC reset guard: {trace:?}");
    assert_eq!(delivered, expected.tcp_delivered(), "TCP guard: {trace:?}");
    drop(send);
    let [up, down] = expected.flows.map(|f| f.offered as u64);
    let result = match expected.status {
        Status::Complete => Poll::Ready(Ok((up, down))),
        Status::Failed(kind) => Poll::Ready(Err(kind)),
        _ => Poll::Pending,
    };
    assert_eq!(outcome, result, "bridge: {trace:?}");
    assert_eq!(drops.get(), 4, "endpoint cleanup: {trace:?}");
    let mut short_write = false;
    for (i, flow) in expected.flows.iter().enumerate() {
        let wire = wires[i].borrow();
        let offered = &DATA[i][..flow.offered];
        let closing = flow.eof && flow.offered == flow.delivered;
        let shutdown = closing.then_some(flow.shutdown.map_or(Poll::Pending, Poll::Ready));
        assert_eq!(wire.credit, None, "unused grant {i}: {trace:?}");
        assert_eq!(wire.readable, 0, "unbuffered data {i}: {trace:?}");
        assert_eq!(
            wire.written,
            offered[..flow.delivered],
            "sink {i}: {trace:?}"
        );
        assert_eq!(
            wire.waiting,
            offered.get(flow.delivered).copied(),
            "blocked {i}: {trace:?}"
        );
        assert!(!closing || wire.saw_eof, "missing EOF {i}: {trace:?}");
        assert_eq!(wire.shutdown, shutdown, "shutdown {i}: {trace:?}");
        short_write |= wire.short_write;
    }
    short_write
}

#[test]
fn duplex_interleavings() {
    let initial = Model::default();
    let mut seen = HashSet::from([initial]);
    let mut queue = VecDeque::from([(initial, Vec::new())]);
    let mut edges = 0;
    let mut delivered_edges = 0;
    let mut running = 0;
    let mut short_write = false;
    while let Some((state, mut trace)) = queue.pop_front() {
        running += usize::from(state.status == Status::Running);
        for step in steps() {
            let Some(next) = state.advance(step) else {
                continue;
            };
            trace.push(step);
            short_write |= replay(&trace, next);
            edges += 1;
            delivered_edges += usize::from(next.tcp_delivered());
            if seen.insert(next) && next.status == Status::Running {
                queue.push_back((next, trace.clone()));
            }
            trace.pop();
        }
    }
    eprintln!(
        "TCP bridge: {} states ({running} running), {edges} edges",
        seen.len()
    );
    // Each flow has six (offered, delivered) pairs, open or at EOF, plus
    // three closed lengths per accepted shutdown reply. Both closed is terminal.
    assert_eq!(running, (12 + 3) * (12 + 6) - 3 * 6);
    // Per direction: 6 EOF, 4 data, 12 read faults, 6 * 4 write outcomes
    // and 3 * 3 shutdown replies, paired with every opposite flow state.
    let grants = 6 + 4 + 12 + 6 * 4 + 3 * 3;
    assert_eq!(edges, 2 * (1 + running) + grants * (15 + 18));
    // The delivery signal is determined by the shutdown reply, so it splits
    // the existing graph without introducing new transitions.
    assert_eq!(seen.len(), 1_378);
    let delivered_states = seen.iter().filter(|state| state.tcp_delivered()).count();
    // Per completed download: 12 running, 12 cancelled, 3 complete, 6 failed
    // upload shutdowns and 27 distinct read/write failures (some overlap).
    assert_eq!(delivered_states, 6 * (12 + 12 + 3 + 6 + 27));
    // Enter via shutdown from any upload state; then poll, cancel or grant
    // upload I/O from the 12 still-running upload states.
    assert_eq!(delivered_edges, 6 * (15 + 2 * 12 + grants));
    assert!(short_write, "no actual short write observed");
}
