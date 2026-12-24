//! The thaw fence's own rules: what starts a catch-up, what answers it, what
//! it holds and for how long.

use super::*;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::metrics::B2buaMetrics;
use crate::router::test_support;

const MS: Duration = Duration::from_millis(1);

/// A fence on `w0` holding one call `w0` serves and `w1` backs up, and one
/// `w1` serves and `w0` backs up; the pulse stamped now.
fn fence_with_calls() -> (ThawFence, Arc<sip_txn::LoopPulse>, String, String) {
    let state = CallState::new("w0", B2buaMetrics::new());
    let src = "10.0.0.9:5060".parse().unwrap();
    let place = |pri: &str, bak: &str, tag: &str| {
        let invite = test_support::invite(pri, bak, tag);
        state.create_placed(build_initial_call(
            &invite,
            src,
            &B2buaConfig::default(),
            &mut sip_ids::TurnIds::fixed(1),
            0,
        ))
    };
    let own = place("w0", "w1", "own");
    let copy = place("w1", "w0", "copy");
    let pulse = Arc::new(sip_txn::LoopPulse::ticking());
    pulse.ticked();
    let fence = ThawFence::new(
        ThawBounds::default(),
        Awake::default(),
        pulse.clone(),
        state,
        "w0".to_string(),
    );
    (fence, pulse, own, copy)
}

/// A gap past the freeze bound holds the call this node serves until its
/// backup's stream answers a catch-up asked after the gap; a stream opened
/// before the gap answers nothing, and the copy served for another primary
/// is never held.
#[tokio::test(start_paused = true)]
async fn a_gap_holds_the_own_call_until_a_stream_opened_after_it_answers() {
    let (fence, _pulse, own, copy) = fence_with_calls();
    let before = fence.stream_opening("w1");
    fence.caught_up("w1", before);
    assert!(!fence.holds(&own), "answered: nothing held");

    fence.router_woke(ThawBounds::default().freeze_gap + MS);
    assert!(fence.holds(&own), "the gap holds the call its backup may have taken");
    assert!(!fence.holds(&copy), "a copy for another primary is not held");
    fence.caught_up("w1", before);
    assert!(fence.holds(&own), "the stream opened before the gap answers nothing");

    let after = fence.stream_opening("w1");
    assert!(after > before);
    fence.caught_up("w1", after);
    assert!(!fence.holds(&own), "a stream opened after the gap answers it");
}

/// A call this node reclaims after its backup answered is rechecked until a
/// turn of it passes, as those resident at the answer are.
#[tokio::test(start_paused = true)]
async fn a_call_reclaimed_after_the_answer_is_rechecked() {
    let (fence, _pulse, own, copy) = fence_with_calls();
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    assert!(fence.rechecks(&own) && !fence.rechecks(&copy));
    fence.recheck_passed(&own);
    assert!(!fence.rechecks(&own), "a turn found no write of the backup");

    fence.reclaimed(&own);
    assert!(fence.rechecks(&own), "rechecked with no answer to come");
    fence.recheck_passed(&own);
    assert!(!fence.rechecks(&own));
}

/// A gap at the freeze bound starts nothing, and one gap read by the router
/// and by the heartbeat starts one catch-up.
#[tokio::test(start_paused = true)]
async fn one_gap_starts_one_catch_up_and_one_at_the_bound_none() {
    let (fence, _pulse, own, _) = fence_with_calls();
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    fence.router_woke(ThawBounds::default().freeze_gap);
    assert!(!fence.holds(&own), "at the bound, not past it");

    let gap = ThawBounds::default().freeze_gap + MS;
    tokio::time::advance(gap).await;
    fence.router_woke(gap);
    let asked = fence.asked("w1");
    fence.router_woke(gap);
    assert_eq!(fence.asked("w1"), asked, "the same gap read again asks nothing more");
}

/// A catch-up nobody answers stops holding at its bound.
#[tokio::test(start_paused = true)]
async fn an_unanswered_catch_up_holds_until_its_bound() {
    let (fence, _pulse, own, _) = fence_with_calls();
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    fence.router_woke(ThawBounds::default().freeze_gap + MS);
    tokio::time::advance(ThawBounds::default().catch_up - MS).await;
    assert!(fence.holds(&own), "inside the bound");
    tokio::time::advance(MS).await;
    assert!(!fence.holds(&own), "past it the held work proceeds");
}

/// A stream opening while a catch-up is held answers that one; a catch-up
/// asked after the opening is past it, and the stream is told so.
#[tokio::test(start_paused = true)]
async fn a_catch_up_asked_after_a_stream_opened_is_past_it() {
    let (fence, _pulse, own, _) = fence_with_calls();
    let first = fence.stream_opening("w1");
    assert_eq!(fence.stream_opening("w1"), first, "held: the next stream answers it");
    fence.router_woke(ThawBounds::default().freeze_gap + MS);
    let past = tokio::time::timeout(MS, fence.asked_past("w1", first)).await;
    assert!(past.is_ok(), "the gap asks past the open stream");
    let reopened = fence.stream_opening("w1");
    fence.caught_up("w1", reopened);
    assert!(!fence.holds(&own));
}

/// While the router's pulse is older than the freeze bound the outbox holds
/// the own call's entries, and a wait for it ends once the node ran the
/// catch-up bound.
#[tokio::test(start_paused = true)]
async fn a_router_not_running_holds_effects_for_the_catch_up_bound() {
    let (fence, pulse, own, copy) = fence_with_calls();
    tokio::time::advance(ThawBounds::default().freeze_gap + MS).await;
    assert!(fence.holds_effects(&own), "the router stands: its call's effects wait");
    assert!(!fence.holds_effects(&copy));
    let started = Instant::now();
    fence.cleared(&own).await;
    assert!(started.elapsed() >= ThawBounds::default().catch_up, "{:?}", started.elapsed());
    pulse.ticked();
    assert!(!fence.holds_effects(&own), "the router turns again");
}
