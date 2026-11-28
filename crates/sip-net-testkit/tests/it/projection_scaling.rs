//! The wire projection's work grows with the recording, not with its square.
//!
//! Each recorded half of a message (a send, its arrival, its consumption, a
//! re-emission, a loss) finds its other half through an index, so a
//! recording four times longer costs about four times the instructions the
//! projection retires (`insn-counter`, a deterministic work count: the verdict
//! is a growth factor, never a time).

use insn_counter::InsnCounter;
use layer_harness::Stamped;
use sip_net::{ReEmitKind, RecvDisposition, UdpPacket};
use sip_net_testkit::{to_sip_entries, SendOutcome, SignalingNetworkEvent, WireStamp};

const CALLER: &str = "192.0.2.10:5060";
const CALLEE: &str = "198.51.100.20:5060";

/// Growth beyond the recording's own a linear projection may show: room for
/// the sort by stamp and the hash tables' growth, none for a term in the square.
const SLACK: f64 = 1.5;

/// One exchange in every `REEMIT_EVERY` also carries a re-emission the callee
/// receives, and one in every `LOST_EVERY` a further send its loss model
/// drops after the send returned.
const REEMIT_EVERY: usize = 4;
const LOST_EVERY: usize = 8;

/// A recording of `exchanges` messages from the caller to the callee, each
/// sent, delivered and read.
struct Recording {
    events: Vec<Stamped<SignalingNetworkEvent>>,
    seq: u64,
}

impl Recording {
    fn push(&mut self, event: SignalingNetworkEvent) {
        self.seq += 1;
        self.events.push(Stamped { event, seq: self.seq, at_ms: self.seq });
    }

    fn sent(&mut self, msg: &[u8]) {
        self.push(SignalingNetworkEvent::SendCalled {
            bind_key: CALLER.to_string(),
            to: CALLEE.parse().unwrap(),
            msg: msg.to_vec(),
        });
        self.push(SignalingNetworkEvent::SendResult {
            bind_key: CALLER.to_string(),
            outcome: SendOutcome::Ok,
        });
    }

    fn arrived(&mut self, msg: &[u8]) -> UdpPacket {
        let packet = UdpPacket::unparsed(msg.to_vec(), CALLER.parse().unwrap(), self.seq);
        self.push(SignalingNetworkEvent::RecvItem {
            bind_key: CALLEE.to_string(),
            packet: packet.clone(),
            disposition: RecvDisposition::Delivered,
            wire: WireStamp::of_bytes(msg),
        });
        packet
    }

    fn of(exchanges: usize) -> Recording {
        let mut r = Recording { events: Vec::new(), seq: 0 };
        for i in 0..exchanges {
            let msg = format!("OPTIONS sip:{i}@example.com SIP/2.0\r\nCSeq: {i} OPTIONS\r\n\r\n");
            r.sent(msg.as_bytes());
            let packet = r.arrived(msg.as_bytes());
            r.push(SignalingNetworkEvent::RecvConsumed { bind_key: CALLEE.to_string(), packet });
            if i % REEMIT_EVERY == 0 {
                r.push(SignalingNetworkEvent::ReEmit {
                    bind_key: CALLER.to_string(),
                    to: CALLEE.parse().unwrap(),
                    msg: msg.as_bytes().to_vec(),
                    kind: ReEmitKind::Retransmit,
                });
                r.arrived(msg.as_bytes());
            }
            if i % LOST_EVERY == 0 {
                let lost =
                    format!("MESSAGE sip:{i}@example.com SIP/2.0\r\nCSeq: {i} MESSAGE\r\n\r\n");
                r.sent(lost.as_bytes());
                r.push(SignalingNetworkEvent::SendLost {
                    bind_key: CALLER.to_string(),
                    to: CALLEE.parse().unwrap(),
                    msg: lost.into_bytes(),
                });
            }
        }
        r
    }
}

/// The instructions the projection of `exchanges` retires, the least of
/// three runs (a page fault or a lazily bound symbol only adds), after
/// checking it paired every half the recording holds.
fn projection_cost(counter: &mut InsnCounter, exchanges: usize) -> u64 {
    let recording = Recording::of(exchanges);
    let entries = to_sip_entries(&recording.events);
    let reemits = exchanges.div_ceil(REEMIT_EVERY);
    let lost = exchanges.div_ceil(LOST_EVERY);
    assert_eq!(entries.len(), exchanges + reemits + lost, "one entry per send and re-emission");
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.reemit.is_none() && e.received_ms.is_some() && e.recv_note.is_none())
            .count(),
        exchanges,
        "each send pairs with its arrival, which a read consumed"
    );
    assert_eq!(
        entries.iter().filter(|e| e.reemit.is_some() && e.received_ms.is_some()).count(),
        reemits,
        "each re-emission pairs with an arrival of its own"
    );
    assert_eq!(
        entries.iter().filter(|e| !e.delivered).count(),
        lost,
        "each send its loss model dropped is undelivered"
    );
    (0..3)
        .map(|_| {
            counter.measure(|| to_sip_entries(&recording.events)).expect("the counter reads").1
        })
        .min()
        .unwrap_or_default()
}

#[test]
fn the_projection_grows_with_the_recording_not_its_square() {
    let mut counter = InsnCounter::open().unwrap_or_else(|e| {
        panic!(
            "no user-space instruction counter ({e}): this test reads the instructions the \
             projection retires through perf_event_open, on a host with a hardware counter \
             and /proc/sys/kernel/perf_event_paranoid at 2 or lower"
        )
    });
    let (small, large) = (1_000, 4_000);
    let at_small = projection_cost(&mut counter, small);
    let at_large = projection_cost(&mut counter, large);
    let growth = at_large as f64 / at_small as f64;
    let allowed = (large / small) as f64 * SLACK;
    println!("projection {small} -> {large} exchanges: instructions x{growth:.2}");
    assert!(
        growth <= allowed,
        "the projection of {small} -> {large} exchanges grew instructions x{growth:.2} \
         ({at_small} -> {at_large}), allowed x{allowed:.2}"
    );
}
