//! **An ACK sent again, once**: R1's exception 4 (`docs/guide/ha.md`), a request
//! sent again, once. A takeover sends each confirmed dialog's ACK of the 2xx its last
//! INVITE took at its seed, and the dead node may have sent that ACK already; the
//! callee's UAS core discards the repeat (RFC 3261 §13.3.1.4). A body reading what
//! reaches the callee steps over that one repeat and nothing else: a second repeat,
//! or an ACK the callee never had, still surfaces where the body reads it.

use std::net::SocketAddr;
use std::time::Duration;

use failover_harness::FailoverHarness;
use scenario_harness::agent::{Agent, ServerTxn};
use scenario_harness::Proxy;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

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

/// A direct call between two parties; the caller then sends its ACK twice more,
/// each copy under a branch of its own so the callee's transaction layer passes
/// it up (§17.1.1.3: an ACK of a 2xx is its own transaction). The first repeat
/// is stepped over, the second surfaces.
#[tokio::test(start_paused = true)]
async fn the_first_repeat_of_an_ack_is_stepped_over_and_a_second_surfaces() {
    let mut fh = FailoverHarness::new("ack-sent-again-once", &["b1", "b2"]);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).send().await;
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let ack = bob.receive("ACK").await;
    let ack = ack.request();
    let wire = String::from_utf8_lossy(ack.image()).into_owned();
    let branch = ack.top_via().branch().expect("the ACK's branch").to_string();

    for (copy, surfaced) in [("z9hG4bK-again-1", 0), ("z9hG4bK-again-2", 1)] {
        let again = wire.replace(&branch, copy);
        alice.try_send_datagram(again.as_bytes(), bob.addr()).await.expect("the copy leaves");
        fh.advance(Duration::from_millis(10)).await;
        assert_eq!(
            drain_tu_past_an_ack_sent_again_once(&fh, &bob).await,
            surfaced,
            "copy {copy}: one repeat is stepped over, a second surfaces",
        );
    }

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    fh.tear_down().await;
}
