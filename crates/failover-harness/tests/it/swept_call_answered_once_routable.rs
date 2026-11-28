//! **A swept ringing call answered at its returned node once it is routable.**
//! The ringing call's node crashes and its backup's departure sweep takes the
//! call over (ADR-0047). The node restarts, recovers its record from the
//! backup and parks the call it reclaims, writing it once (D7), while its own
//! endpoint does not read ready (ADR-0055 §8). Its writes reach the backup
//! late, as a reclaim burst over a loaded partition does. The front proxy then
//! publishes the node `Unknown`: the callee's 200, its next Via naming the
//! node, reaches the node, while the caller's in-dialog ACK still goes to the
//! backup (ADR-0050 §4).
//!
//! ```text
//!   b1 crashes; b2's sweep takes the ringing call over
//!   b1 restarts, recovers from b2, reads ready itself, its endpoint not;
//!                    its writes reach b2 300 ms late
//!   parked           b1 parks the call and writes it once, sending nothing;
//!                    b2's copy stands down on that write
//!   b1 routable      its endpoint reads ready, the proxy publishes it Unknown
//!   answer           the callee answers at b1; the caller ACKs to b2,
//!                    which relays the ACK to b1
//! ```
//!
//! - The burst drained before the node is routable: the caller gets the 200
//!   alone, the callee its ACK, and the call lives on to the caller's BYE.
//! - The answer's write still late when the caller's ACK reaches the backup,
//!   past the 100 ms hold cap: the backup hears the node on its stream, so it
//!   takes nothing over and relays the ACK to the node unchanged (ADR-0047
//!   D1). The node ACKs the callee once and the call lives on to the caller's
//!   BYE.
//! - The same, the caller's INVITE offerless: the callee's 2xx makes the offer
//!   and the caller's ACK, relayed by the backup, carries the answer, which the
//!   node's ACK to the callee carries on (RFC 3264 §5).
//!
//! Beyond the failover sweep: a swept call answered as its node turns routable, or with its write
//! late.

use std::time::Duration;

use failover_harness::WorkerHealth;

use crate::departure_support::B1;
use crate::ringing_call_taken_over_on_departure::{
    depart, place, place_offerless, Callee, Placed, ANSWER, OFFER,
};
use crate::swept_call_primary_returns::{answer, hang_up_and_settle, port, reboot, sent};

/// How late the returned node's writes reach the backup: past the 100 ms
/// replication hold cap.
const LAG_MS: u64 = 300;

/// The node restarts with its writes `LAG_MS` late, recovers its record from
/// the backup and becomes ready itself, its endpoint not: it parks the call,
/// sends nothing, and the backup's copy stands down on its reclaim write.
async fn return_parked(p: &mut Placed) {
    p.fh.delay("b1", "b2", LAG_MS);
    let before = from_b1(p);
    reboot(p).await;
    p.fh.flap_not_ready("b1");
    p.w_b2.simulate_peer_added("b1");
    let ready = p
        .fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || p.w_b1.is_ready())
        .await;
    assert!(ready, "the returning node became ready");
    let stood_down =
        p.fh.pump_until(Duration::from_millis(100), Duration::from_secs(5), async || {
            !p.w_b2.serves(&p.ringing_ref)
        })
        .await;
    assert!(stood_down, "the takeover copy stands down before its node is routable");
    assert!(p.w_b1.parks(&p.ringing_ref), "the returned node parks the call, unarmed");
    assert_eq!(from_b1(p), before, "the parked node sends nothing before it is routable");
}

/// How many ACKs the node `b1` sent, every incarnation alike.
fn acks_from_b1(p: &Placed) -> usize {
    sent(p, p.bob.addr(), b"ACK sip:bob@").iter().filter(|&&from| from == port(B1)).count()
}

/// How many SIP messages the node `b1` sent, every incarnation alike.
fn from_b1(p: &Placed) -> usize {
    p.fh.sip_entries().iter().filter(|e| e.from.port() == port(B1)).count()
}

/// The node's endpoint reads ready and the proxy publishes it `Unknown`.
fn routable(p: &mut Placed) {
    p.fh.flap_ready("b1");
    p.proxy.set_health("b1", WorkerHealth::Unknown);
}

/// The burst of reclaim writes drained before the node turned routable: the
/// callee answers at once at the node, the caller's ACK reaches the backup,
/// which holds the answer; the call lives on to the caller's BYE.
#[tokio::test(start_paused = true)]
async fn a_swept_call_answered_as_its_returned_node_turns_routable_stays_up() {
    let mut p = place("swept-call-answered-as-node-turns-routable", Callee::Ringing).await;
    depart(&mut p).await;
    return_parked(&mut p).await;
    p.fh.heal("b1", "b2");
    routable(&mut p);

    let answered = answer(&mut p).await;
    p.fh.advance(Duration::from_secs(2)).await;
    assert_eq!(
        sent(&p, p.alice.addr(), b"SIP/2.0 200").last(),
        Some(&port(B1)),
        "the returned node relays the callee's 200"
    );
    answered_alone(&p);
    p.proxy.set_health("b1", WorkerHealth::Alive);
    hang_up_and_settle(p, answered, &[]).await;
}

/// The answer's write still reaches the backup past the hold cap when the
/// caller's ACK does: the backup, hearing the node on its stream, relays the
/// ACK to it unchanged (ADR-0047 D1) rather than read it as a lost write.
/// The node ACKs the callee once and the call lives on to the caller's BYE.
#[tokio::test(start_paused = true)]
async fn a_swept_call_answered_with_its_answer_write_late_stays_up() {
    let mut p = place("swept-call-answered-answer-write-late", Callee::Ringing).await;
    depart(&mut p).await;
    return_parked(&mut p).await;
    routable(&mut p);

    let (acks, relayed) = (acks_from_b1(&p), p.w_b2.metrics().routed_relayed_total());
    let answered = answer(&mut p).await;
    p.fh.advance(Duration::from_secs(1)).await;
    assert_eq!(
        p.w_b2.metrics().routed_relayed_total(),
        relayed + 1,
        "the backup relays the caller's ACK to the node"
    );
    assert_eq!(acks_from_b1(&p), acks + 1, "the node ACKs the callee's 2xx once");
    answered_alone(&p);
    p.fh.heal("b1", "b2");
    p.proxy.set_health("b1", WorkerHealth::Alive);
    hang_up_and_settle(p, answered, &[]).await;
}

/// The late answer write with the caller's INVITE offerless: the callee's 200
/// offers, and the caller's ACK carrying the answer reaches the backup, which
/// relays it to the node. The node ACKs the 2xx with the caller's answer
/// (RFC 3264 §5) and the call lives on to the caller's BYE.
#[tokio::test(start_paused = true)]
async fn a_swept_delayed_offer_call_answered_with_its_answer_write_late_carries_the_answer() {
    let mut p = place_offerless("swept-delayed-offer-answer-write-late", Callee::Ringing).await;
    depart(&mut p).await;
    return_parked(&mut p).await;
    routable(&mut p);

    let relayed = p.w_b2.metrics().routed_relayed_total();
    p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    p.ringing.expect(200).await;
    let answered = p.ringing.ack_with(Some(OFFER)).await;
    let ack = p.bob.receive("ACK").await;
    let answer = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert!(answer.lines().any(|l| l == "m=audio 10000 RTP/AVP 0"), "the ACK carries the answer");
    p.fh.advance(Duration::from_secs(1)).await;
    assert_eq!(
        p.w_b2.metrics().routed_relayed_total(),
        relayed + 1,
        "the backup relays the caller's ACK to the node"
    );
    answered_alone(&p);
    p.fh.heal("b1", "b2");
    p.proxy.set_health("b1", WorkerHealth::Alive);
    hang_up_and_settle(p, answered, &[]).await;
}

/// No node ends the answered call: no CANCEL to the callee, no BYE to either
/// party.
fn answered_alone(p: &Placed) {
    assert!(sent(p, p.bob.addr(), b"CANCEL").is_empty(), "no node CANCELs the answered callee");
    assert!(sent(p, p.alice.addr(), b"BYE").is_empty(), "no node ends the answered call");
    assert!(sent(p, p.bob.addr(), b"BYE").is_empty(), "no node BYEs the answered callee");
}
