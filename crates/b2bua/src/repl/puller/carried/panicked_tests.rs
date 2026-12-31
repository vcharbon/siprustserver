//! A copy whose drop panics costs its own call only: the sweep goes on to the
//! others, and the bootstrap completes on the same stream.

use std::sync::Arc;

use repl_net::frame::Partition;

use super::tests::{cut, key, noop, pump, put, quiet, Node};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

struct PanicsOnDrop(String);

impl TurnProbe for PanicsOnDrop {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let of_the_call = matches!(step, SharedStep::Uncarried(call_ref) if call_ref == self.0);
        assert!(!of_the_call, "probe: panic as the copy is dropped");
    }
}

/// Pass 1 carries X1 to X5 and is cut; all end on `w0`; pass 2 carries Y alone
/// and catches up. X3's drop panics: the others go all the same, on either
/// flow, and the Reclaim flow takes its calls back behind the sweep.
#[tokio::test(start_paused = true)]
async fn the_sweep_goes_on_past_a_copy_whose_drop_panics() {
    for flow in [Partition::Bak, Partition::Pri] {
        let mut node = Node::new(flow);
        node.probe = TurnProbes::new(Arc::new(PanicsOnDrop(key(flow, "x3"))));
        let ended = ["x1", "x2", "x3", "x4", "x5"];
        let _cancel = node.pull_plain(vec![
            cut(ended.iter().map(|id| put(flow, (1, 5), id, 1)).collect()),
            quiet(vec![put(flow, (1, 9), "y", 1), noop((1, 9))]),
        ]);
        pump(1_100).await;

        for id in ended {
            assert_eq!(node.holds(id).await, id == "x3", "{flow:?}: {id}");
        }
        assert!(node.holds("y").await, "{flow:?}: the call the last pass carried");
        assert_eq!(node.swept(), 4, "{flow:?}");
        let reclaimed = node.reclaim_commands().last().is_some_and(|last| last == "reclaim all");
        assert_eq!(reclaimed, flow == Partition::Pri, "{flow:?}");
    }
}
