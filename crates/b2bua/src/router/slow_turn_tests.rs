//! One call's turn holds a runtime thread as the router loop, which the calls
//! share, is out of its budget on that thread: the loop goes on on the other
//! thread, and another call is served meanwhile. Real threads.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use b2bua_sdk::event::CallEvent;
use shared_loop::testkit::{on_one_of_two_threads, Busy};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::oneshot;

use super::test_support::{answered, node_probed};
use crate::decision::ScriptedDecisionEngine;
use crate::store::CallTopology;
use crate::turn_probe::{Hold, TurnMark, TurnPoint, TurnProbe, TurnProbes};

/// The events between the two calls', more than one budget takes.
const BETWEEN: usize = 400;

/// Holds the thread of the first turn of the call `slow` until a turn of
/// another call ran, and tells whether one did.
struct SlowTurn {
    busy: Busy,
    served: AtomicBool,
    tell: Mutex<Option<oneshot::Sender<bool>>>,
}

impl TurnProbe for SlowTurn {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point != TurnPoint::Logged {
            return None;
        }
        if !mark.call_ref.contains("slow") {
            self.served.store(true, Ordering::SeqCst);
        } else if let Some(tell) = self.tell.lock().unwrap().take() {
            let served = || self.served.load(Ordering::SeqCst);
            let _ = tell.send(self.busy.hold_this_one(served));
        }
        None
    }
}

fn raised(call_ref: &str) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call_ref.into(),
        topic: "raised".into(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

#[test]
fn a_call_is_served_while_the_turn_of_another_holds_a_thread() {
    let served = on_one_of_two_threads(|busy| async move {
        let (tell, told) = oneshot::channel();
        let served = AtomicBool::new(false);
        let probe = SlowTurn { busy, served, tell: Mutex::new(Some(tell)) };
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let probes = TurnProbes::new(Arc::new(probe));
        let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
        let ctx = n.core.router_ctx();
        let [slow, other] = ["slow", "other"].map(|cid| answered("w0", "w1", cid));
        for call in [&slow, &other] {
            ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 0)));
        }
        ctx.reentry_tx.send(raised(&slow.call_ref)).unwrap();
        for _ in 0..BETWEEN {
            ctx.reentry_tx.send(super::quiesced::notice("no-call".into())).unwrap();
        }
        ctx.reentry_tx.send(raised(&other.call_ref)).unwrap();
        told.await.expect("the slow turn ends")
    });
    assert!(served, "the other call waited out the slow turn");
}
