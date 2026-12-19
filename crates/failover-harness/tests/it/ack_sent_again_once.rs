//! **An ACK sent again, once**: R1's exception 4 (`docs/guide/ha.md`), a request
//! sent again, once. A takeover sends each confirmed dialog's ACK of the 2xx its last
//! INVITE took at its seed, and the dead node may have sent that ACK already; the
//! callee's UAS core discards the repeat (RFC 3261 §13.3.1.4). A body reading what
//! reaches the callee steps over that one repeat and nothing else: a second repeat,
//! or an ACK the callee never had, still surfaces where the body reads it.

use std::net::SocketAddr;

use failover_harness::FailoverHarness;
use scenario_harness::agent::{Agent, ServerTxn};
use scenario_harness::Proxy;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

/// Whether `ack` is an ACK the wire carried to `at` exactly twice, by Call-ID and
/// CSeq number: once before, and this copy sent again.
fn sent_again_once(fh: &FailoverHarness, at: SocketAddr, ack: &SipRequest) -> bool {
    if ack.method() != "ACK" {
        return false;
    }
    let parser = CustomParser::new();
    let copies = fh
        .sip_entries()
        .into_iter()
        .filter(|e| e.to == at && e.opens_with("ACK "))
        .filter(|e| {
            matches!(parser.parse(&e.raw), Ok(SipMessage::Request(r))
                if r.call_id().as_str() == ack.call_id().as_str()
                    && r.cseq().seq() == ack.cseq().seq())
        })
        .count();
    copies == 2
}

/// [`Agent::drain_tu`] past the ACK a takeover sent again, once: every other
/// TU-visible datagram queued at `party` is counted, a further repeat included.
pub(crate) async fn drain_tu_past_an_ack_sent_again_once(
    fh: &FailoverHarness,
    party: &Agent,
) -> usize {
    let mut n = 0;
    while let Some(msg) = party.take_queued().await {
        match msg {
            SipMessage::Request(r) if sent_again_once(fh, party.addr(), &r) => {}
            _ => n += 1,
        }
    }
    n
}

/// [`Agent::receive`] of a `method` request, stepping over at most one ACK a
/// takeover sent again, once: the ACK awaited is the one the request after it
/// draws.
pub(crate) async fn receive_past_an_ack_sent_again_once(
    fh: &FailoverHarness,
    party: &Agent,
    method: &str,
) -> ServerTxn {
    let txn = party.receive(method).await;
    if !sent_again_once(fh, party.addr(), txn.request()) {
        return txn;
    }
    party.receive(method).await
}

/// The scripted `hop` forwards to `callee` the ACK a takeover sent again, once,
/// through it; the callee's next receive discards it (§13.3.1.4).
pub(crate) async fn forward_an_ack_sent_again_once(
    fh: &FailoverHarness,
    hop: &Proxy,
    callee: SocketAddr,
) {
    let ack = hop.forward_request(callee).await;
    assert!(
        sent_again_once(fh, hop.addr(), &ack),
        "{} forwards an ACK the takeover sent again, once (R1 exception 4): {}",
        hop.name(),
        String::from_utf8_lossy(ack.image()),
    );
}
