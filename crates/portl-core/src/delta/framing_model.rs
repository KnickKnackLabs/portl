//! Finite language: all 13 sequences of zero, one or two records from
//! {one-byte raw, two-byte raw, plain POST with a two-byte body} for upload
//! v2/v3, or {one-byte raw, two-byte raw, two-byte literal} for reply v3.
//! Append END, then each of the tails [0, 255] and [255, 0]. Expose every
//! prefix (including empty) with transport open, checking the shared prefixes
//! through END once per schedule. For each pending prefix, separately deliver
//! FIN, reset, or `BrokenPipe`. For each cut before the last byte of END has
//! arrived, also resume with all bytes through END, then deliver FIN. Read
//! and write widths independently range over {one byte, unbounded}.
//! Single-threaded scripted I/O; no network or workers. Excludes malformed
//! record headers, compressed records, HTTP classification beyond the one
//! POST, writer backpressure/failure, and dropping a pending decoder
//! (see record/tests.rs and download/tests.rs).

use std::cell::{Cell, RefCell};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xxhash_rust::xxh64::xxh64;

use super::{Exchange, History, Version, download, record};

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Upload(Version),
    Reply,
}

impl Protocol {
    fn version(self) -> Version {
        match self {
            Self::Upload(version) => version,
            Self::Reply => Version::V3,
        }
    }

    fn end(self) -> &'static [u8] {
        match self {
            Self::Upload(_) => &[0],
            Self::Reply => &[0, 0],
        }
    }

    async fn decode(
        self,
        input: &Input<'_>,
        mut output: &Output,
        exchange: &Exchange,
    ) -> Completion {
        let result = match self {
            Self::Upload(_) => record::decode(input, &mut output, exchange)
                .await
                .map(|()| Completion::Upload),
            Self::Reply => download::decode(input, &mut output, exchange)
                .await
                .map(|report| Completion::Reply {
                    logical: report.logical,
                    framed: report.framed,
                    compressed: report.compressed,
                    records: report.records,
                }),
        };
        match result {
            Ok(completion) => completion,
            Err(error) => match self {
                Self::Upload(_) => {
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|error| error.kind() == io::ErrorKind::ConnectionReset)
                    {
                        Completion::Reset
                    } else {
                        Completion::Invalid
                    }
                }
                Self::Reply => match error.downcast_ref::<download::ReplyReadError>() {
                    Some(download::ReplyReadError::Reset) => Completion::Reset,
                    Some(download::ReplyReadError::Closed) => Completion::Closed,
                    None => Completion::Invalid,
                },
            },
        }
    }
}

struct Frame {
    wire: Vec<u8>,
    payload: &'static [u8],
}

fn alphabet(protocol: Protocol) -> [Frame; 3] {
    const REQUEST: &[u8] = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
        Content-Length: 2\r\n\r\n{}";
    match protocol {
        Protocol::Upload(_) => {
            let mut fields = [b'P', 0, 0, 0, 0, 0, 0];
            let body_len = b"{}".len();
            let head_len = u16::try_from(REQUEST.len() - body_len).unwrap();
            fields[1..3].copy_from_slice(&head_len.to_be_bytes());
            fields[3..].copy_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes());
            let check = xxh64(&[fields.as_slice(), REQUEST].concat(), 0).to_be_bytes();
            [
                Frame {
                    wire: b"R\0\0\0\x01a".to_vec(),
                    payload: b"a",
                },
                Frame {
                    wire: b"R\0\0\0\x02\0\xff".to_vec(),
                    payload: b"\0\xff",
                },
                Frame {
                    wire: [fields.as_slice(), &check, REQUEST].concat(),
                    payload: REQUEST,
                },
            ]
        }
        Protocol::Reply => [
            Frame {
                wire: b"\0\x01a".to_vec(),
                payload: b"a",
            },
            Frame {
                wire: b"\0\x02\0\xff".to_vec(),
                payload: b"\0\xff",
            },
            Frame {
                wire: b"\x40\x02!\0".to_vec(),
                payload: b"!\0",
            },
        ],
    }
}

struct Word<'a> {
    records: [Option<&'a Frame>; 2],
    end: usize,
    wires: [Vec<u8>; 2],
}

impl<'a> Word<'a> {
    fn new(protocol: Protocol, records: [Option<&'a Frame>; 2]) -> Self {
        let mut wire = Vec::new();
        for frame in records.iter().flatten() {
            wire.extend_from_slice(&frame.wire);
        }
        wire.extend_from_slice(protocol.end());
        let end = wire.len();
        let mut reversed = wire.clone();
        wire.extend_from_slice(&[0, 255]);
        reversed.extend_from_slice(&[255, 0]);
        Self {
            records,
            end,
            wires: [wire, reversed],
        }
    }

    // Derive output from the emitted spans, not by parsing the wire. Uploads
    // dispatch only complete records; reply literals stream each present byte.
    fn output(&self, protocol: Protocol, cut: usize) -> Vec<u8> {
        let mut output = Vec::new();
        let mut offset = 0;
        for frame in self.records.iter().flatten() {
            offset += frame.wire.len();
            let len = if cut >= offset {
                frame.payload.len()
            } else if matches!(protocol, Protocol::Reply) {
                cut.saturating_sub(offset - frame.payload.len())
            } else {
                0
            };
            output.extend_from_slice(&frame.payload[..len]);
        }
        output
    }

    fn fin(&self, protocol: Protocol, cut: usize, logical: usize) -> Completion {
        if cut != self.end {
            return Completion::Invalid;
        }
        match protocol {
            Protocol::Upload(_) => Completion::Upload,
            Protocol::Reply => Completion::Reply {
                logical: logical as u64,
                framed: cut as u64,
                compressed: 0,
                records: self.records.iter().flatten().count() as u64,
            },
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Tail {
    Open,
    Fin,
    Reset,
    Closed,
}

struct Input<'a> {
    wire: &'a [u8],
    limit: Cell<usize>,
    width: usize,
    cursor: Cell<usize>,
    tail: Cell<Tail>,
    tail_reads: Cell<usize>,
}

impl AsyncRead for &Input<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.cursor.get();
        let n = (self.limit.get() - pos)
            .min(dst.remaining())
            .min(self.width);
        if n != 0 {
            dst.put_slice(&self.wire[pos..pos + n]);
            self.cursor.set(pos + n);
        } else if dst.remaining() != 0 {
            self.tail_reads.set(self.tail_reads.get() + 1);
            return match self.tail.get() {
                Tail::Open => Poll::Pending,
                Tail::Fin => Poll::Ready(Ok(())),
                Tail::Reset => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Tail::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
        }
        Poll::Ready(Ok(()))
    }
}

struct Output {
    width: usize,
    bytes: RefCell<Vec<u8>>,
}

impl AsyncWrite for &Output {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(self.width);
        self.bytes.borrow_mut().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("decoder shut down the borrowed writer")
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Completion {
    Invalid,
    Reset,
    Closed,
    Upload,
    Reply {
        logical: u64,
        framed: u64,
        compressed: u64,
        records: u64,
    },
}

#[derive(Clone, Copy, Debug)]
enum Schedule {
    Terminate(Tail),
    Resume,
    Trailing,
}

fn check_prefix(
    protocol: Protocol,
    word: &Word<'_>,
    wire: &[u8],
    cut: usize,
    schedule: Schedule,
    [read, write]: [usize; 2],
) {
    let input = Input {
        wire,
        limit: Cell::new(cut),
        width: read,
        cursor: Cell::new(0),
        tail: Cell::new(Tail::Open),
        tail_reads: Cell::new(0),
    };
    let writer = Output {
        width: write,
        bytes: RefCell::new(Vec::new()),
    };
    let exchange = Exchange::new(
        History::default(),
        "example.invalid",
        8317,
        protocol.version(),
    );
    // Disable cooperative yields, so Pending on this scripted I/O means waiting
    // for transport, not merely yielding after consuming Tokio's task budget.
    let mut decoder = pin!(tokio::task::unconstrained(
        protocol.decode(&input, &writer, &exchange)
    ));
    let cx = &mut Context::from_waker(Waker::noop());
    let trace = || {
        format!(
            "{protocol:?}: wire={wire:02x?}, cut={cut}, read={read}, write={write}, {schedule:?}"
        )
    };
    let assert_io = |cursor, tail_reads, expected: &[u8]| {
        assert_eq!(input.cursor.get(), cursor, "{}", trace());
        assert_eq!(input.tail_reads.get(), tail_reads, "{}", trace());
        assert_eq!(writer.bytes.borrow().as_slice(), expected, "{}", trace());
    };
    let expected = word.output(protocol, cut);
    let open = decoder.as_mut().poll(cx);
    if cut > word.end {
        assert_eq!(open, Poll::Ready(Completion::Invalid), "{}", trace());
        assert_io(word.end + 1, 0, &expected);
        return;
    }
    assert_eq!(open, Poll::Pending, "{}", trace());
    assert_io(cut, 1, &expected);

    let (tail, cut, expected, tail_reads) = match schedule {
        Schedule::Terminate(tail) => (tail, cut, expected, 2),
        Schedule::Resume => {
            input.limit.set(word.end);
            let complete = word.output(protocol, word.end);
            assert_eq!(decoder.as_mut().poll(cx), Poll::Pending, "{}", trace());
            assert_io(word.end, 2, &complete);
            (Tail::Fin, word.end, complete, 3)
        }
        Schedule::Trailing => unreachable!(),
    };
    input.tail.set(tail);
    let closed = match tail {
        Tail::Fin => word.fin(protocol, cut, expected.len()),
        Tail::Reset => Completion::Reset,
        Tail::Closed if matches!(protocol, Protocol::Reply) => Completion::Closed,
        Tail::Closed => Completion::Invalid,
        Tail::Open => unreachable!(),
    };
    assert_eq!(
        decoder.as_mut().poll(cx),
        Poll::Ready(closed),
        "{}",
        trace()
    );
    assert_io(cut, tail_reads, &expected);
}

#[test]
fn finite_byte_language() {
    for protocol in [
        Protocol::Upload(Version::V2),
        Protocol::Upload(Version::V3),
        Protocol::Reply,
    ] {
        let frames = alphabet(protocol);
        let mut words = vec![Word::new(protocol, [None, None])];
        for first in &frames {
            words.push(Word::new(protocol, [Some(first), None]));
            for second in &frames {
                words.push(Word::new(protocol, [Some(first), Some(second)]));
            }
        }
        let mut open_polls = 0;
        let mut terminal_polls = 0;
        let mut resumptions = 0;
        // Shortest inputs first. Empty + FIN kills EOF-as-END; END alone +
        // open kills END-as-FIN. Neither mutant needs a payload to distinguish it.
        for cut in 0..=words.iter().map(|word| word.wires[0].len()).max().unwrap() {
            for word in &words {
                let wire = &word.wires[0];
                if cut > wire.len() {
                    continue;
                }
                for read in [1, usize::MAX] {
                    for write in [1, usize::MAX] {
                        let widths = [read, write];
                        if cut > word.end {
                            for wire in &word.wires {
                                check_prefix(protocol, word, wire, cut, Schedule::Trailing, widths);
                                open_polls += 1;
                            }
                            continue;
                        }
                        for tail in [Tail::Fin, Tail::Reset, Tail::Closed] {
                            check_prefix(
                                protocol,
                                word,
                                wire,
                                cut,
                                Schedule::Terminate(tail),
                                widths,
                            );
                            open_polls += 1;
                            terminal_polls += 1;
                        }
                        if cut < word.end {
                            check_prefix(protocol, word, wire, cut, Schedule::Resume, widths);
                            open_polls += 2;
                            terminal_polls += 1;
                            resumptions += 1;
                        }
                    }
                }
            }
        }
        println!(
            "{protocol:?}: {} words, {open_polls} open polls, {terminal_polls} terminal polls, {resumptions} resumption schedules",
            words.len()
        );
    }
}
