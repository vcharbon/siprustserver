//! The thaw hold at its cap: with [`HELD_MAX`] events held, an event of a
//! call that has events held goes behind them, so a call's events keep their
//! order; one of a call with none held is taken in at once.

use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;

use super::{ThawHold, HELD_MAX};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::metrics::B2buaMetrics;
use crate::repl::{Awake, ThawBounds, ThawFence};
use crate::router::test_support;
use crate::router::txn_event::Arrival;
use crate::store::{CallState, InMemoryCallStore};

/// A fence on `w0` past a freeze gap, holding the two calls `w0` serves and
/// `w1` backs up: their backup's catch-up is asked and unanswered.
fn fence_holding_two_calls() -> (ThawFence, String, String) {
    let state = CallState::new(Arc::new(InMemoryCallStore::new()), "w0", B2buaMetrics::new());
    let src = "10.0.0.9:5060".parse().unwrap();
    let place = |tag: &str| {
        state.create_placed(build_initial_call(
            &test_support::invite("w0", "w1", tag),
            src,
            &B2buaConfig::default(),
            &mut sip_ids::TurnIds::fixed(1),
            0,
        ))
    };
    let (first, second) = (place("first"), place("second"));
    let pulse = Arc::new(sip_txn::LoopPulse::ticking());
    pulse.ticked();
    let bounds = ThawBounds::default();
    let freeze_gap = bounds.freeze_gap;
    let fence = ThawFence::new(bounds, Awake::default(), pulse, state, "w0".to_string());
    let opened = fence.stream_opening("w1");
    fence.caught_up("w1", opened);
    fence.router_woke(freeze_gap + Duration::from_millis(1));
    assert!(fence.holds(&first) && fence.holds(&second), "the gap holds both calls");
    (fence, first, second)
}

/// An event of `call_ref`, told apart from its others by `n`.
fn event(call_ref: &str, n: u32) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call_ref.to_string(),
        topic: "thaw-hold-order".to_string(),
        outcome: n.to_string(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// The numbers of the events held for `call_ref`, in the order held.
fn held_of(hold: &ThawHold, call_ref: &str) -> Vec<String> {
    hold.held
        .iter()
        .filter(|(held, ..)| held == call_ref)
        .filter_map(|(_, ev, _)| match ev {
            CallEvent::InternalEvent { outcome, .. } => Some(outcome.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn past_the_cap_an_event_of_a_call_with_events_held_goes_behind_them() {
    let (fence, first, second) = fence_holding_two_calls();
    let mut hold = ThawHold::default();
    let arrival = Arrival::default();
    assert!(hold.take_of(&fence, first.clone(), event(&first, 1), arrival).is_none());
    for n in 1..HELD_MAX {
        let filler = format!("filler-{n}");
        hold.held.push_back((filler.clone(), event(&filler, 0), arrival));
    }
    assert_eq!(hold.held.len(), HELD_MAX, "the hold is at its cap");

    let behind = hold.take_of(&fence, first.clone(), event(&first, 2), arrival);
    assert!(behind.is_none(), "an event of a call with an event held goes behind it");
    assert_eq!(held_of(&hold, &first), ["1", "2"], "the call's events in arrival order");
    let none_held = hold.take_of(&fence, second.clone(), event(&second, 1), arrival);
    assert!(none_held.is_some(), "past the cap, a call with none held is taken in at once");
}
