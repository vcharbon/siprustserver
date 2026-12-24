//! A panic while an undecided call waits, parked or its park deferred, for the
//! node's endpoint to read ready (ADR-0051 §5): in the park itself, which the
//! backup hears of all the same, or as the router takes in a copy of the
//! caller's INVITE, which is no new call to refuse.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::deferred_copy_tests::Scene;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};
use b2bua_sdk::event::CallEvent;

/// Panics at the next `left` steps `picks` names.
struct PanicsOn {
    picks: fn(&SharedStep<'_>) -> bool,
    left: AtomicUsize,
}

impl PanicsOn {
    fn times(times: usize, picks: fn(&SharedStep<'_>) -> bool) -> Arc<Self> {
        Arc::new(Self { picks, left: AtomicUsize::new(times) })
    }
}

impl TurnProbe for PanicsOn {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let one_less = |left: usize| left.checked_sub(1);
        let picked = (self.picks)(&step)
            && self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less).is_ok();
        assert!(!picked, "probe: panic at {step:?}");
    }
}

fn placed(step: &SharedStep<'_>) -> bool {
    matches!(step, SharedStep::Placed(_))
}

fn a_datagram(step: &SharedStep<'_>) -> bool {
    matches!(step, SharedStep::Event(CallEvent::Sip { .. }))
}

/// The primary's writes of the call parked by a reclaim, `panics` of whose
/// parks panicked once the call was placed.
async fn writes_of_a_park(panics: usize) -> i64 {
    let s = Scene::probed_closed(TurnProbes::new(PanicsOn::times(panics, placed))).await;
    s.record_arrives().await;
    s.reclaim().await;
    let ctx = s.n.core.router_ctx();
    assert!(ctx.state.is_parked(&s.call.call_ref), "{panics} panics: the call is parked");
    assert_eq!(s.n.metrics.handler_panics_total(), panics as u64);
    let held = ctx.state.peek_enveloped(&s.call.call_ref).expect("resident");
    s.answered_by_the_armed_call().await;
    held.topology.expect("a replicated call").gen
}

/// The write that stands the backup's takeover copy down (ADR-0047 D7) leaves
/// once, whether the park panicked before it or not.
#[tokio::test(start_paused = true)]
async fn the_backup_hears_of_a_call_whose_park_panicked() {
    let undisturbed = writes_of_a_park(0).await;
    assert_eq!(writes_of_a_park(1).await, undisturbed);
}

#[tokio::test(start_paused = true)]
async fn a_lost_copy_of_a_parked_call_s_invite_is_not_refused() {
    let probe = PanicsOn::times(0, a_datagram);
    let s = Scene::probed_closed(TurnProbes::new(probe.clone())).await;
    s.record_arrives().await;
    s.reclaim().await;
    probe.left.store(1, Ordering::SeqCst);
    s.retransmit().await;
    assert_eq!(s.n.metrics.handler_panics_total(), 1, "the copy is lost");
    s.answered_by_the_armed_call().await;
}

#[tokio::test(start_paused = true)]
async fn a_lost_copy_of_a_deferred_call_s_invite_is_not_refused() {
    let probe = PanicsOn::times(0, a_datagram);
    let s = Scene::probed_closed(TurnProbes::new(probe.clone())).await;
    s.record_arrives().await;
    let held = s.n.core.router_ctx().state.lock(&s.call.call_ref).await;
    s.reclaim().await;
    probe.left.store(1, Ordering::SeqCst);
    s.retransmit().await;
    assert_eq!(s.n.metrics.handler_panics_total(), 1, "the copy is lost");
    let finals = s.finals().await;
    assert!(finals.is_empty(), "nothing answers the copy: {finals:?}");
    drop(held);
    sip_clock::testkit::settle().await;
    s.answered_by_the_armed_call().await;
}
