//! The wire projection's work grows with the recording, not with its square.
//!
//! Each recorded half of a message (a send, its arrival, its consumption, a
//! re-emission, a loss) finds its other half through an index, so a
//! recording `STEP` times longer costs about `STEP` times the instructions
//! the projection retires (`insn-counter`, a deterministic work count: the
//! verdict is a growth factor, never a time). Each recording keeps long what
//! a search per half would scan: the halves already paired ahead of the
//! next, the losses no send claims, the copies of one datagram on its flow.

use insn_counter::InsnCounter;
use layer_harness::Stamped;
use sip_net::{ReEmitKind, RecvDisposition, UdpPacket};
use sip_net_testkit::{to_sip_entries, SendOutcome, SignalingNetworkEvent, WireStamp};
use tokio::time::Instant;

const CALLER: &str = "192.0.2.10:5060";
const CALLEE: &str = "198.51.100.20:5060";

/// A destination no recorded bind holds: what is sent there leaves the
/// recording's horizon.
const OUTSIDE: &str = "203.0.113.30:5060";

/// The exchanges of the smaller recording measured.
const SMALL: usize = 1_000;

/// How many times longer the larger recording measured is.
const STEP: usize = 8;

/// How far the growth of a linear projection's instructions may exceed the
/// recording's: room for the sort by stamp and the hash tables' growth, none
/// for a term in the square.
const SLACK: f64 = 1.5;

/// One exchange in every `LOST_EVERY` also carries a send its loss model
/// drops inside the send's own call.
const LOST_EVERY: usize = 8;

/// A recording of messages from the caller to the callee, with what its
/// projection must pair.
struct Recording {
    events: Vec<Stamped<SignalingNetworkEvent>>,
    seq: u64,
    read: usize,
    reemitted: usize,
    lost: usize,
    outside: usize,
    /// Losses no send's own call recorded: each a lost re-send, an entry of
    /// its own.
    unclaimed: usize,
}

impl Recording {
    fn new() -> Recording {
        Recording {
            events: Vec::new(),
            seq: 0,
            read: 0,
            reemitted: 0,
            lost: 0,
            outside: 0,
            unclaimed: 0,
        }
    }

    fn push(&mut self, event: SignalingNetworkEvent) {
        self.seq += 1;
        self.events.push(Stamped { event, seq: self.seq, at_ms: self.seq });
    }

    fn sent_to(&mut self, to: &str, msg: &[u8]) {
        self.push(SignalingNetworkEvent::SendCalled {
            bind_key: CALLER.to_string(),
            to: to.parse().unwrap(),
            msg: msg.to_vec(),
        });
        self.push(SignalingNetworkEvent::SendResult {
            bind_key: CALLER.to_string(),
            outcome: SendOutcome::Ok,
        });
    }

    fn arrived(&mut self, msg: &[u8]) -> UdpPacket {
        let packet =
            UdpPacket::unparsed(msg.to_vec(), CALLER.parse().unwrap(), Some(Instant::now()));
        self.push(SignalingNetworkEvent::RecvItem {
            bind_key: CALLEE.to_string(),
            packet: packet.clone(),
            disposition: RecvDisposition::Delivered,
            wire: WireStamp::of_bytes(msg),
        });
        packet
    }

    /// `msg` sent to the callee, delivered and read.
    fn read(&mut self, msg: &[u8]) {
        self.sent_to(CALLEE, msg);
        let packet = self.arrived(msg);
        self.push(SignalingNetworkEvent::RecvConsumed { bind_key: CALLEE.to_string(), packet });
        self.read += 1;
    }

    /// `msg` re-emitted to the callee and delivered.
    fn reemitted(&mut self, msg: &[u8]) {
        self.push(SignalingNetworkEvent::ReEmit {
            bind_key: CALLER.to_string(),
            to: CALLEE.parse().unwrap(),
            msg: msg.to_vec(),
            kind: ReEmitKind::Retransmit,
        });
        self.arrived(msg);
        self.reemitted += 1;
    }

    fn lost(&mut self, msg: &[u8]) {
        self.push(SignalingNetworkEvent::SendLost {
            bind_key: CALLER.to_string(),
            to: CALLEE.parse().unwrap(),
            msg: msg.to_vec(),
        });
    }

    /// `msg` sent to the callee and dropped by its loss model inside the
    /// send's own call.
    fn dropped(&mut self, msg: &[u8]) {
        self.push(SignalingNetworkEvent::SendCalled {
            bind_key: CALLER.to_string(),
            to: CALLEE.parse().unwrap(),
            msg: msg.to_vec(),
        });
        self.lost(msg);
        self.push(SignalingNetworkEvent::SendResult {
            bind_key: CALLER.to_string(),
            outcome: SendOutcome::Ok,
        });
        self.lost += 1;
    }

    /// `exchanges` distinct requests, each read, re-emitted, sent outside the
    /// recording and followed by a loss of bytes no send carried; one in
    /// every `LOST_EVERY` with a send its loss model drops.
    fn traffic(exchanges: usize) -> Recording {
        let mut r = Recording::new();
        for i in 0..exchanges {
            let msg = format!("OPTIONS sip:{i}@example.com SIP/2.0\r\nCSeq: {i} OPTIONS\r\n\r\n");
            r.read(msg.as_bytes());
            r.reemitted(msg.as_bytes());
            r.sent_to(OUTSIDE, msg.as_bytes());
            r.outside += 1;
            let unsent = format!("INFO sip:{i}@example.com SIP/2.0\r\nCSeq: {i} INFO\r\n\r\n");
            r.lost(unsent.as_bytes());
            r.unclaimed += 1;
            if i % LOST_EVERY == 0 {
                let dropped =
                    format!("MESSAGE sip:{i}@example.com SIP/2.0\r\nCSeq: {i} MESSAGE\r\n\r\n");
                r.dropped(dropped.as_bytes());
            }
        }
        r
    }

    /// One request retransmitted `copies` times on one flow, each copy
    /// delivered and read.
    fn storm(copies: usize) -> Recording {
        let mut r = Recording::new();
        let msg = b"OPTIONS sip:storm@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        for _ in 0..copies {
            r.read(msg);
        }
        r
    }

    /// Asserts the projection paired every half the recording holds.
    fn assert_paired(&self) {
        let entries = to_sip_entries(&self.events);
        assert_eq!(
            entries.len(),
            self.read + self.reemitted + self.lost + self.outside + self.unclaimed,
            "one entry per send, re-emission and lost re-send"
        );
        let read = entries
            .iter()
            .filter(|e| e.reemit.is_none() && e.received_ms.is_some() && e.recv_note.is_none())
            .count();
        assert_eq!(read, self.read, "each send pairs with its arrival, which a read consumed");
        assert_eq!(
            entries.iter().filter(|e| e.reemit.is_some() && e.received_ms.is_some()).count(),
            self.reemitted,
            "each re-emission pairs with an arrival of its own"
        );
        assert_eq!(
            entries.iter().filter(|e| !e.delivered).count(),
            self.lost + self.unclaimed,
            "each send its loss model dropped, and each lost re-send, is undelivered"
        );
        assert_eq!(
            entries.iter().filter(|e| e.delivered && e.received_ms.is_none()).count(),
            self.outside,
            "each send outside the recording left its horizon"
        );
    }
}

/// The instructions the projection of `recording` retires, the least of
/// three runs (a page fault or a lazily bound symbol only adds), after
/// checking it paired every half the recording holds.
fn projection_cost(counter: &mut InsnCounter, recording: &Recording) -> u64 {
    recording.assert_paired();
    (0..3)
        .map(|_| {
            counter.measure(|| to_sip_entries(&recording.events)).expect("the counter reads").1
        })
        .min()
        .unwrap_or_default()
}

/// Asserts the projection of `record(STEP * SMALL)` retires at most `STEP`
/// times, with `SLACK`, the instructions of `record(SMALL)`.
fn assert_linear(name: &str, record: fn(usize) -> Recording) {
    let mut counter = InsnCounter::open().unwrap_or_else(|e| {
        panic!(
            "no user-space instruction counter ({e}): this test reads the instructions the \
             projection retires through perf_event_open, on a host with a hardware counter \
             and /proc/sys/kernel/perf_event_paranoid at 2 or lower"
        )
    });
    let large = STEP * SMALL;
    let at_small = projection_cost(&mut counter, &record(SMALL));
    let at_large = projection_cost(&mut counter, &record(large));
    let growth = at_large as f64 / at_small as f64;
    let allowed = STEP as f64 * SLACK;
    println!("{name} projection {SMALL} -> {large}: instructions x{growth:.2}");
    assert!(
        growth <= allowed,
        "the {name} projection of {SMALL} -> {large} grew instructions x{growth:.2} \
         ({at_small} -> {at_large}), allowed x{allowed:.2}"
    );
}

#[test]
fn the_projection_grows_with_the_recording_not_its_square() {
    assert_linear("traffic", Recording::traffic);
}

#[test]
fn a_retransmission_storm_on_one_flow_grows_linearly() {
    assert_linear("storm", Recording::storm);
}
