//! **RFC 3261 §17.2.2 — a PRACK queued behind the turn that ends its call
//! draws the same 200 on every copy.** The caller's PRACK reaches this stack
//! while the callee's final ends the call: its server transaction opens, its
//! event waits behind the terminating turn, and the release forgets the
//! transaction before the PRACK is answered from the released call's book
//! (RFC 3262 §3). The caller's retransmission of that PRACK, sent when the
//! network lost the 200, draws that 200 again, never the 481 of a request
//! naming nothing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Harness};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipResponse};
use tokio::sync::watch;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// Past the PRACK's transit to this stack, far short of T1.
const TRANSIT: Duration = Duration::from_millis(10);
/// Long enough for an answer to come back, far short of Timer J.
const BEFORE_TIMER_J: Duration = Duration::from_millis(1000);

/// Once armed, holds the next release where its call left the live map, before
/// its transactions and queue are torn down, until opened.
struct HeldRelease {
    armed: AtomicBool,
    parked: AtomicBool,
    open: watch::Receiver<bool>,
}

impl TurnProbe for HeldRelease {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn release_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        if !self.armed.swap(false, Ordering::SeqCst) {
            return None;
        }
        self.parked.store(true, Ordering::SeqCst);
        let mut open = self.open.clone();
        Some(Box::pin(async move {
            let _ = open.wait_for(|o| *o).await;
        }))
    }
}

/// The PRACK responses `b2bua` sent `alice` on the recorded wire past entry
/// `mark`: the wire, not her queue, so a repeated final her stack absorbs is
/// counted too.
fn prack_answers_since(h: &Harness, alice: &Agent, b2bua: SocketAddr, mark: usize) -> Vec<u16> {
    h.wire_entries()
        .into_iter()
        .skip(mark)
        .filter(|e| e.from == b2bua && e.to == alice.addr())
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Response(r)) if r.cseq().method().as_str() == "PRACK" => Some(r),
            _ => None,
        })
        .map(|r: SipResponse| r.status())
        .collect()
}

/// The caller CANCELs a call ringing reliably; the callee's 487 ends it, and
/// the caller's PRACK of the ring reaches this stack while that turn's release
/// is held. Released, the call answers the PRACK 200 from its book, outside
/// the transaction the release forgot; the caller's copy of that PRACK draws
/// the same 200.
#[tokio::test(start_paused = true)]
async fn a_prack_queued_behind_the_release_draws_its_200_again_on_its_copy() {
    let h = Harness::with_transit_delay("b2bua-late-prack-behind-the-release", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let (open, gate) = watch::channel(false);
    let held = Arc::new(HeldRelease {
        armed: AtomicBool::new(false),
        parked: AtomicBool::new(false),
        open: gate,
    });
    let b2bua = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
        .turn_probe(TurnProbes::new(held.clone()))
        .start(&h, "b2bua", &at)
        .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_header("Require", "100rel").with_header("RSeq", "4711").await;
    let ringing = call.expect(180).await;

    let mut cxl = call.cancel().await;
    cxl.expect(200).await;
    call.expect(487).await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    held.armed.store(true, Ordering::SeqCst);
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    settle_until(|| held.parked.load(Ordering::SeqCst)).await;
    assert!(held.parked.load(Ordering::SeqCst), "the 487's turn holds its call's release");

    let mark = h.wire_entries().len();
    let (mut late, prack) =
        call.try_prack_with_request(&ringing).await.expect("alice PRACKs the reliable 180");
    h.advance(TRANSIT).await;
    assert!(
        prack_answers_since(&h, &alice, b2bua.addr, mark).is_empty(),
        "the PRACK waits behind the terminating turn"
    );
    open.send_replace(true);
    late.expect(200).await;
    assert_eq!(
        b2bua.txn_metrics().released_unanswered_forgotten(),
        1,
        "the release forgot the PRACK's transaction before its answer"
    );

    alice.try_send_datagram(prack.image(), b2bua.addr).await.expect("the copy leaves");
    h.advance(BEFORE_TIMER_J).await;
    alice.drain().await;
    assert_eq!(
        prack_answers_since(&h, &alice, b2bua.addr, mark),
        vec![200, 200],
        "the copy draws the same 200 (RFC 3261 §17.2.2)"
    );
    assert_eq!(
        b2bua.metrics().late_prack_answered_total(),
        1,
        "one late PRACK, answered on each of its copies"
    );

    h.advance(Duration::from_secs(1)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
