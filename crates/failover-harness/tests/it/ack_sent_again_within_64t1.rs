//! **An ACK sent again within 64·T1**: R1's exception 4 (`docs/guide/ha.md`).
//! A worker that takes a call over may send the ACK of a 2xx again within 64·T1
//! of the turn that composed it, and the dead node may have sent it already; the
//! callee absorbs
//! the repeat (RFC 3261 §13.3.1.4). A body reading what reaches the callee steps
//! over such a repeat and nothing else: an ACK is a repeat when an earlier copy
//! reached the same address, byte-identical apart from the relay stamps
//! (`received`, `rport`) below the top Via, within 64·T1 of the first copy. A
//! first-ever ACK, a recomposed one, or a repeat past 64·T1 surfaces where the
//! body reads it.

use std::net::SocketAddr;

use failover_harness::FailoverHarness;
use scenario_harness::agent::{Agent, ServerTxn};
use scenario_harness::rfc_timers::T1;
use scenario_harness::Proxy;
use sip_message::sniff::{equal_except, Except};
use sip_message::{SipMessage, SipRequest};

/// The answerer's 2xx ladder, 64·T1 (RFC 3261 §13.3.1.4), in ms.
#[expect(clippy::cast_possible_truncation, reason = "a const: 64·T1 in ms fits a u64")]
const WINDOW_MS: u64 = 64 * T1.as_millis() as u64;

/// Whether the datagram `log[i]` is an ACK sent again within 64·T1: `log` holds
/// what reached one address, in wire order, each with when it left; an earlier
/// entry is the same ACK apart from relay stamps, and the first such left no
/// more than 64·T1 before it.
fn sent_again_within_64t1(log: &[(&[u8], u64)], i: usize) -> bool {
    let Some(&(ack, at)) = log.get(i) else { return false };
    if !ack.starts_with(b"ACK ") {
        return false;
    }
    log[..i]
        .iter()
        .find(|(earlier, _)| equal_except(earlier, ack, &[Except::RelayStamps]))
        .is_some_and(|&(_, first)| at.saturating_sub(first) <= WINDOW_MS)
}

/// Whether the last datagram that reached `at` for which `copy` holds, read
/// from the wire log of `fh`, is an ACK sent again within 64·T1.
fn last_sent_again(fh: &FailoverHarness, at: SocketAddr, copy: impl Fn(&[u8]) -> bool) -> bool {
    let entries: Vec<_> = fh.sip_entries().into_iter().filter(|e| e.to == at).collect();
    let log: Vec<(&[u8], u64)> = entries.iter().map(|e| (&e.raw[..], e.sent_ms)).collect();
    log.iter().rposition(|(raw, _)| copy(raw)).is_some_and(|i| sent_again_within_64t1(&log, i))
}

/// Whether `ack`, as it reached `at`, is an ACK sent again within 64·T1: its
/// copy is the last that reached `at` with those exact bytes.
fn ack_sent_again(fh: &FailoverHarness, at: SocketAddr, ack: &SipRequest) -> bool {
    last_sent_again(fh, at, |raw| raw == ack.image())
}

/// [`Agent::drain_tu`] past the ACKs a takeover sent again within 64·T1: every
/// other TU-visible datagram queued at `party` is counted.
pub(crate) async fn drain_tu_past_acks_sent_again(fh: &FailoverHarness, party: &Agent) -> usize {
    let mut n = 0;
    while let Some(msg) = party.take_queued().await {
        match msg {
            SipMessage::Request(r) if ack_sent_again(fh, party.addr(), &r) => {}
            _ => n += 1,
        }
    }
    n
}

/// [`Agent::receive`] of a `method` request, stepping over the ACKs a takeover
/// sent again within 64·T1: the ACK awaited is the first that is no repeat.
pub(crate) async fn receive_past_acks_sent_again(
    fh: &FailoverHarness,
    party: &Agent,
    method: &str,
) -> ServerTxn {
    loop {
        let txn = party.receive(method).await;
        if !ack_sent_again(fh, party.addr(), txn.request()) {
            return txn;
        }
    }
}

/// The scripted `hop` forwards to `callee` an ACK a takeover sent again within
/// 64·T1 through it, the last ACK that reached it; the callee absorbs it
/// (§13.3.1.4).
pub(crate) async fn forward_an_ack_sent_again(
    fh: &FailoverHarness,
    hop: &Proxy,
    callee: SocketAddr,
) {
    let ack = hop.forward_request(callee).await;
    assert!(
        ack.method() == "ACK" && last_sent_again(fh, hop.addr(), |raw| raw.starts_with(b"ACK ")),
        "{} forwards an ACK a takeover sent again within 64·T1 (R1 exception 4): {}",
        hop.name(),
        String::from_utf8_lossy(ack.image()),
    );
}

const ACK: &[u8] = b"ACK sip:bob@192.0.2.2:5070 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.9:5080;branch=z9hG4bKhop\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5091;branch=z9hG4bKack-1;rport=5091;received=192.0.2.1\r\n\
CSeq: 1 ACK\r\n\r\n";

/// [`ACK`] as a second worker sent it, the hop stamping its own port.
const ACK_STAMPED_AGAIN: &[u8] = b"ACK sip:bob@192.0.2.2:5070 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.9:5080;branch=z9hG4bKhop\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5091;branch=z9hG4bKack-1;rport=5092;received=192.0.2.1\r\n\
CSeq: 1 ACK\r\n\r\n";

/// [`ACK`] composed again, on a branch of its own.
const ACK_RECOMPOSED: &[u8] = b"ACK sip:bob@192.0.2.2:5070 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.9:5080;branch=z9hG4bKhop\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5091;branch=z9hG4bKack-2;rport=5091;received=192.0.2.1\r\n\
CSeq: 1 ACK\r\n\r\n";

/// The first copy of an ACK surfaces even when a repeat follows it; each
/// repeat inside 64·T1 of it, stamped again or not, is stepped over.
#[test]
fn the_first_copy_surfaces_and_its_repeats_within_64t1_are_stepped_over() {
    let log = [(ACK, 0), (ACK_STAMPED_AGAIN, 1_000), (ACK, 32_000)];
    let stepped: Vec<_> = (0..log.len()).map(|i| sent_again_within_64t1(&log, i)).collect();
    assert_eq!(stepped, [false, true, true]);
}

/// An ACK on a new branch is a new ACK, never a repeat.
#[test]
fn a_recomposed_ack_surfaces() {
    let log = [(ACK, 0), (ACK_RECOMPOSED, 1_000)];
    assert!(!sent_again_within_64t1(&log, 1));
}

/// A repeat past 64·T1 of the first copy surfaces, whatever copy came between.
#[test]
fn a_repeat_past_64t1_surfaces() {
    let log = [(ACK, 0), (ACK, 20_000), (ACK, 32_001)];
    assert!(sent_again_within_64t1(&log, 1));
    assert!(!sent_again_within_64t1(&log, 2));
}
