//! **A relay session gone that reaches a node holding only a copy of the
//! call is dropped there; the call lives on at its owner.** No incident: a
//! healthy cluster, the call served by its primary P, its backup B holding
//! the replica. A node posts a session gone when the relay answers "not
//! held" to a far address it stated: B posts one when it served the call
//! after a takeover and handed it back to P before the answer came. The test
//! posts that event on B as one already in flight. B finds no call of the
//! session resident: it counts `no_call`, sends nothing and takes nothing
//! over. The call goes on at P and ends with its own BYE.
//!
//! ```text
//!   alice ──INVITE──▶ proxy ──▶ P ──▶ bob   (P serves, B holds the replica)
//!   B ◀── session gone (late "not held")    B: no_call, nothing sent
//!   bob ──BYE──▶ P ──▶ alice                 the call ends at P
//! ```

use std::time::Duration;

use b2bua::anchor::{session_gone, GoneOutcome, GoneSource};
use failover_harness::{assert_call_fully_released, ReplicatedB2buaSut};

use crate::anchored_support::anchored;
use crate::departure_support::placed;
use crate::inflight_resend::bring_up;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_session_gone_on_a_node_holding_a_copy_is_dropped_and_the_call_lives_on_at_its_owner() {
    let (mut fh, relay) = anchored("anchored-session-gone-on-a-copy");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let (primary, backup) = if pri_ord == "b1" { (&w_b1, &w_b2) } else { (&w_b2, &w_b1) };
    let [session] = relay.held().try_into().expect("the call holds one session");
    assert!(!backup.serves(&call_ref), "the backup holds a copy, not the call");

    let mark = fh.sip_entries().len();
    backup.post_event(session_gone(&session, GoneSource::NotHeld).expect("an incarnation"));
    fh.advance(Duration::from_millis(200)).await;

    let sent = fh.sip_entries().into_iter().skip(mark).filter(|e| e.from == backup.sip_addr());
    assert_eq!(sent.count(), 0, "the copy sends nothing");
    assert!(!backup.serves(&call_ref), "and takes nothing over");
    assert!(primary.serves(&call_ref), "the call lives on at its owner");
    assert_counted(backup, GoneOutcome::NoCall);
    assert_eq!(relay.held(), [session], "the session is not released");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let released = fh.settle_terminal(async || relay.held().is_empty()).await;
    assert!(released, "the call's end releases its session");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_released(&[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// `worker` counted one session gone, answered not held, and it came to
/// `outcome`; no other.
fn assert_counted(worker: &ReplicatedB2buaSut, outcome: GoneOutcome) {
    let counts = worker.relay_counts().expect("the worker is given the relay");
    for (source, counted, n) in counts.sessions_gone.rows() {
        let expected = u64::from(source == GoneSource::NotHeld && counted == outcome);
        assert_eq!(n, expected, "{} {}: {counts:?}", source.label(), counted.label());
    }
}
