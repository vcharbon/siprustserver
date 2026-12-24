//! A lost event its call's own turn would not have taken ends no call
//! (ADR-0051 §5): one of an earlier call on the ref, the fire of a timer the
//! ledger does not hold, the CANCEL of another INVITE than the call's. Judged
//! as the loss is, and again once the turn holding the call lets it go.

use b2bua_sdk::event::CallEvent;
use call::{Call, TimerEntry, TimerKey, TimerScope, TimerType};

use super::settle;
use super::tests::cancelled;
use crate::limiter::refresh_batch::RefreshAnswered;
use crate::limiter::RefreshOutcome;
use crate::router::test_support::{answered, node, Node};
use crate::router::txn_event::Arrival;
use crate::store::CallTopology;

async fn serving(call: &Call) -> Node {
    let n = node("w0").await;
    create(&n, call);
    n
}

fn create(n: &Node, call: &Call) {
    let placed = Some(CallTopology::new("w0", "w1", 1, 0));
    n.core.router_ctx().state.create(call.clone(), placed);
}

/// The verdicts the reaper drew once `event` was lost.
async fn verdicts_on(n: &Node, event: CallEvent) -> u64 {
    let before = n.metrics.reaper_verdicts_total();
    settle(n.core.router_ctx(), event, Arrival::default(), None).await;
    sip_clock::testkit::settle().await;
    n.metrics.reaper_verdicts_total() - before
}

/// An event the node raised for the call of `incarnation` on `call`'s ref.
fn raised(call: &Call, incarnation: &str) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call.call_ref.clone(),
        topic: "raised".into(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: Some(incarnation.to_string()),
    }
}

/// `call` as another call on its ref, a later one.
fn reborn(call: &Call) -> Call {
    let mut later = answered("w0", "w1", "later");
    later.call_ref = call.call_ref.clone();
    assert_ne!(later.incarnation(), call.incarnation());
    later
}

#[tokio::test(start_paused = true)]
async fn a_lost_event_of_an_earlier_call_ends_no_other() {
    let earlier = answered("w0", "w1", "earlier");
    let later = reborn(&earlier);
    let n = serving(&later).await;
    assert_eq!(verdicts_on(&n, raised(&earlier, earlier.incarnation())).await, 0);
    assert_eq!(verdicts_on(&n, raised(&later, later.incarnation())).await, 1);
}

/// The event's own call ends while its settling waits for the lock, and
/// another call is born on the ref.
#[tokio::test(start_paused = true)]
async fn a_call_born_while_the_settling_waits_is_not_ended() {
    let earlier = answered("w0", "w1", "earlier");
    let later = reborn(&earlier);
    let n = serving(&earlier).await;
    let state = &n.core.router_ctx().state;
    let held = state.lock(&earlier.call_ref).await;
    let waiting = verdicts_on(&n, raised(&earlier, earlier.incarnation())).await;
    assert_eq!(waiting, 0, "the turn runs on");
    state.drop_local(&earlier.call_ref);
    create(&n, &later);
    drop(held);
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.reaper_verdicts_total(), 0, "the later call is not ended");
    let limiter = &state.peek(&later.call_ref).expect("live").limiter;
    assert_eq!(limiter.owed_release(), None, "nor is anything written on it");
}

#[tokio::test(start_paused = true)]
async fn a_lost_fire_of_a_disarmed_timer_ends_no_call() {
    let mut call = answered("w0", "w1", "timed");
    let key = TimerKey { timer_type: TimerType::Keepalive, scope: TimerScope::Call };
    call.timers.push(TimerEntry { key: key.clone(), generation: 2, fire_at: 60_000 });
    let n = serving(&call).await;
    let fire = |generation| CallEvent::Timer {
        key: key.clone(),
        generation,
        call_ref: call.call_ref.clone(),
        incarnation: Some(call.incarnation().to_string()),
    };
    assert_eq!(verdicts_on(&n, fire(1)).await, 0, "a superseded fire");
    assert_eq!(verdicts_on(&n, fire(2)).await, 1, "the armed timer's");
}

/// The CANCEL of an INVITE on another CSeq than the one that opened the call:
/// that INVITE's own transaction answered it.
#[tokio::test(start_paused = true)]
async fn a_lost_cancel_of_another_invite_ends_no_call() {
    let call = answered("w0", "w1", "cancelled");
    let n = serving(&call).await;
    let cancel_of = |cseq| {
        let mut event = cancelled("cancelled");
        if let CallEvent::Cancelled { invite_cseq, .. } = &mut event {
            *invite_cseq = Some(cseq);
        }
        let resolved = super::resolve(n.core.router_ctx(), &event).call_ref;
        assert_eq!(resolved.as_deref(), Some(call.call_ref.as_str()));
        event
    };
    assert_eq!(verdicts_on(&n, cancel_of(2)).await, 0, "another INVITE's");
    assert_eq!(verdicts_on(&n, cancel_of(1)).await, 1, "the call's own");
}

/// The CANCEL of a re-INVITE whose relay took its final meanwhile.
#[tokio::test(start_paused = true)]
async fn a_lost_cancel_of_a_settled_reinvite_ends_no_call() {
    let call = answered("w0", "w1", "renegotiated");
    let n = serving(&call).await;
    let mut event = cancelled("renegotiated");
    if let CallEvent::Cancelled { invite_cseq, in_dialog, .. } = &mut event {
        (*invite_cseq, *in_dialog) = (Some(2), true);
    }
    assert_eq!(verdicts_on(&n, event).await, 0, "no re-INVITE is pending");
}

/// The call's own timer has its next refresh asked.
#[tokio::test(start_paused = true)]
async fn a_lost_refresh_answer_ends_no_call() {
    let call = answered("w0", "w1", "counted");
    let n = serving(&call).await;
    let answer = RefreshAnswered {
        call_ref: call.call_ref.clone(),
        key: call.limiter.key().to_string(),
        outcome: RefreshOutcome::Extended,
        held: None,
    };
    assert_eq!(verdicts_on(&n, answer.into_event()).await, 0);
}
