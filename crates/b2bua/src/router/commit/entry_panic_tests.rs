//! A turn's outbox entry that panics, by why it left and what its call's
//! record reads: what it still sends, and whether it strikes the call.

use std::sync::Arc;
use std::time::Duration;

use call::CallModelState;

use super::super::TurnKind;
use super::TurnEntry;
use crate::router::test_support::{answered, node_limited, ReleasedKeys};
use crate::turn_probe::{Hold, Released, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// Panics at each entry's last step.
struct PanicsAtLeft;

impl TurnProbe for PanicsAtLeft {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        assert!(mark.point != TurnPoint::Left, "probe: panic at the entry's last step");
        None
    }
}

/// What an entry left behind: its limiter releases and its verdicts.
#[derive(Debug, PartialEq, Eq)]
struct After {
    released: Vec<String>,
    verdicts: u64,
}

/// Run, `released` as given, an entry that releases the hold `trunk` of a call
/// whose record reads `state`, and panics.
async fn panicked(released: Released, state: CallModelState) -> After {
    let limiter = Arc::new(ReleasedKeys::default());
    let probes = TurnProbes::new(Arc::new(PanicsAtLeft));
    let node = node_limited("w0", limiter.clone(), probes).await;
    let ctx = node.core.router_ctx().clone();
    let mut call = answered("w0", "w1", "entry@unit");
    call.state = state;
    let call_ref = call.call_ref.clone();
    ctx.state.create(call.clone(), None);
    let mark = ((1, 0), true, TurnKind::on_request());
    let entry = TurnEntry {
        limiter_releases: vec!["trunk".into()],
        ..TurnEntry::new(&ctx, &call_ref, Arc::new(call), 0, Vec::new(), mark)
    };
    entry.run(released).await;
    assert_eq!(node.metrics.handler_panics_total(), 1, "{released:?}: the panic is counted once");
    let verdicts = node.metrics.reaper_verdicts_total();
    tokio::time::sleep(Duration::from_millis(1)).await;
    After { released: limiter.keys(), verdicts }
}

fn after(released: &[&str], verdicts: u64) -> After {
    After { released: released.iter().map(|k| k.to_string()).collect(), verdicts }
}

#[tokio::test(start_paused = true)]
async fn an_entry_of_a_live_call_strikes_it() {
    for released in [Released::AtOnce, Released::Applied, Released::Capped, Released::BackupLost] {
        let got = panicked(released, CallModelState::Terminating).await;
        assert_eq!(got.verdicts, 1, "{released:?}");
        assert_eq!(got.released[0], "trunk", "{released:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_of_a_call_leaving_this_node_strikes_nothing() {
    let live = CallModelState::Active;
    assert_eq!(panicked(Released::CallReleased, live).await, after(&["trunk"], 0));
    assert_eq!(panicked(Released::Superseded, live).await, after(&[], 0));
}

#[tokio::test(start_paused = true)]
async fn an_entry_of_an_ended_call_strikes_nothing() {
    let ended = CallModelState::Terminated;
    assert_eq!(panicked(Released::Applied, ended).await, after(&["trunk"], 0));
    assert_eq!(panicked(Released::Superseded, ended).await, after(&[], 0));
}
