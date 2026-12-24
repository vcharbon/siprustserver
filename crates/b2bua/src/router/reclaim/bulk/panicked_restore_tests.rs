//! A stored call whose restore panics in the bulk reclaim's passes, as it is
//! parked or as it is armed (ADR-0051 §5): the pass goes on, the node reads
//! its partition parked and serves the other calls, and the call's own queue
//! takes the step again. One panic costs the call nothing. A restore that
//! panics there too is left: a call not made resident stays in the store, for
//! a later pass; a resident one is ended by the reaper, its CDR written and
//! what it holds released.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use call::Call;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::deferred_copy_tests::Scene;
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{
    answered, caller_bye, heard, node_probed, put_body, src, Node, NODE_SIP_ADDR,
};
use crate::router::ReplCommand;
use crate::store::PartitionRole;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

const PRI: PartitionRole = PartitionRole::Primary;

/// The steps of a call's restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Park,
    Placed,
    Arm,
    Settle,
}

/// Panics at `step` of the restore of the call whose `callRef` holds `cid`,
/// the first `left` times.
struct PanicsAt {
    step: Step,
    cid: &'static str,
    left: AtomicUsize,
}

impl PanicsAt {
    fn times(step: Step, cid: &'static str, times: usize) -> TurnProbes {
        TurnProbes::new(Arc::new(Self { step, cid, left: AtomicUsize::new(times) }))
    }
}

impl TurnProbe for PanicsAt {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let (step, call_ref) = match step {
            SharedStep::Park(r) => (Step::Park, r),
            SharedStep::Placed(r) => (Step::Placed, r),
            SharedStep::Arm(r) => (Step::Arm, r),
            SharedStep::Settle(r) => (Step::Settle, r),
            SharedStep::Event(_) | SharedStep::Reap(_) => return,
        };
        let one_less = |left: usize| left.checked_sub(1);
        let picked = step == self.step
            && call_ref.contains(self.cid)
            && self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less).is_ok();
        assert!(!picked, "probe: panic at {step:?}");
    }
}

/// A node whose partition holds three answered calls, one of them named
/// `poisoned`, and their caller.
struct Restart {
    n: Node,
    caller: Box<dyn UdpEndpoint>,
    poisoned: Call,
    others: Vec<Call>,
}

impl Restart {
    async fn probed(probes: TurnProbes) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let n = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
        let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        let mut poisoned = answered("w0", "w1", "poisoned");
        poisoned.limiter.owe_release();
        let others = vec![answered("w0", "w1", "ahead"), answered("w0", "w1", "zlast")];
        for call in others.iter().chain([&poisoned]) {
            put_body(&n.store, PRI, "w0", call).await;
        }
        Self { n, caller, poisoned, others }
    }

    /// The node's reboot reclaim runs over its partition.
    async fn reclaim(&self) {
        self.n.core.router_ctx().readiness.bulk_reclaims().ask();
        let sender = self.n.core.fail_back_sender().expect("a wired node");
        let _ = sender.send(ReplCommand::ReclaimAll);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    fn all_parked(&self) -> bool {
        self.n.core.router_ctx().readiness.bulk_reclaims().all_parked()
    }

    fn armed(&self, call: &Call) -> bool {
        let state = &self.n.core.router_ctx().state;
        state.contains(&call.call_ref) && !state.is_parked(&call.call_ref)
    }

    fn cdrs_of(&self, call: &Call) -> usize {
        self.n.cdr.snapshot().iter().filter(|c| c.call_ref == call.call_ref).count()
    }

    /// The caller hangs `call` up: answered, and its one CDR written.
    async fn hang_up(&self, call: &Call) {
        let to = SocketAddr::from(NODE_SIP_ADDR);
        self.caller.send_to(&caller_bye(call), to).await.unwrap();
        let lines = heard(self.caller.as_ref(), Duration::from_millis(500)).await;
        assert_eq!(lines, ["SIP/2.0 200 OK"], "the BYE of {} is answered", call.call_ref);
        assert_eq!(self.cdrs_of(call), 1, "the CDR of {}", call.call_ref);
    }

    /// The other calls of the partition are served and end, the node's
    /// router running on, and nothing of the reclaim is left.
    async fn serves_the_others(&self) {
        for call in &self.others {
            assert!(self.armed(call), "restored: {}", call.call_ref);
            self.hang_up(call).await;
        }
        assert_eq!(self.n.core.loops().ended(), None, "the router runs on");
        let ctx = self.n.core.router_ctx();
        assert_eq!(ctx.state.active_count(), 0, "no call is left");
        assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
        assert_eq!(self.n.metrics.timer_live(), 0, "no timer is left behind");
        assert!(!ctx.dispatcher.has_queue(&self.poisoned.call_ref), "no queue is left behind");
    }
}

/// One panic at any step of a call's restore: the pass takes the other calls,
/// the node reads its partition parked, and the call is served.
#[tokio::test(start_paused = true)]
async fn a_restore_that_panics_once_is_taken_again() {
    for step in [Step::Park, Step::Placed, Step::Arm] {
        let r = Restart::probed(PanicsAt::times(step, "poisoned", 1)).await;
        r.reclaim().await;
        assert!(r.all_parked(), "{step:?}: the partition reads parked");
        assert!(r.armed(&r.poisoned), "{step:?}: the call is restored");
        assert_eq!(r.n.metrics.handler_panics_total(), 1, "{step:?}: the panic is counted once");
        assert_eq!(r.n.metrics.reaper_verdicts_total(), 0, "{step:?}: no verdict on the call");
        r.hang_up(&r.poisoned).await;
        r.serves_the_others().await;
    }
}

/// The same for an undecided call, whose caller still waits: her INVITE is
/// answered once, its decision asked again once.
#[tokio::test(start_paused = true)]
async fn an_undecided_call_whose_restore_panics_once_answers_its_caller() {
    for step in [Step::Park, Step::Placed, Step::Arm, Step::Settle] {
        let probes = PanicsAt::times(step, super::deferred_copy_tests::CID, 1);
        let s = Scene::probed(probes).await;
        s.record_arrives().await;
        s.reclaim().await;
        s.answered_once("SIP/2.0 486").await;
        assert_eq!(s.asked.load(Ordering::SeqCst), 1, "{step:?}: the decision asked again once");
        assert_eq!(s.n.metrics.handler_panics_total(), 1, "{step:?}: the panic is counted once");
        s.no_new_call(1).await;
    }
}

/// A call whose every park panics is tried once by the pass and once on its
/// queue, then left where it was, its record undeleted, until a later
/// reclaim, which tries it the same.
#[tokio::test(start_paused = true)]
async fn a_park_that_always_panics_leaves_its_call_in_the_store() {
    let r = Restart::probed(PanicsAt::times(Step::Park, "poisoned", usize::MAX)).await;
    for pass in 1..=2 {
        r.reclaim().await;
        assert!(r.all_parked(), "pass {pass}: the partition reads parked");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(r.n.metrics.handler_panics_total(), 2 * pass, "pass {pass}: two tries");
    }
    let ctx = r.n.core.router_ctx();
    assert!(!ctx.state.contains(&r.poisoned.call_ref), "it is not served here");
    let stored = ctx.state.partition_refs(PRI, "w0").contains(&r.poisoned.call_ref);
    assert!(stored, "its record stays");
    assert_eq!(r.cdrs_of(&r.poisoned), 0, "no node ended it");
    r.serves_the_others().await;
}

/// A call whose every arming panics is tried once by the pass and once on
/// its queue, then ended by the reaper's one verdict: its caller hears a BYE,
/// its CDR is written and its limiter key released.
#[tokio::test(start_paused = true)]
async fn an_arming_that_always_panics_ends_its_call() {
    let r = Restart::probed(PanicsAt::times(Step::Arm, "poisoned", usize::MAX)).await;
    r.n.core.router_ctx().limiter.hold_releases();
    r.reclaim().await;
    assert!(r.all_parked(), "the partition reads parked");
    let lines = heard(r.caller.as_ref(), Duration::from_secs(40)).await;
    assert!(lines.iter().any(|l| l.starts_with("BYE ")), "the caller hears a BYE: {lines:?}");
    assert_eq!(r.n.metrics.handler_panics_total(), 2, "two tries");
    assert_eq!(r.n.metrics.reaper_discharged_total(), 0, "one verdict ended it");
    assert_eq!(r.cdrs_of(&r.poisoned), 1, "its one CDR");
    let released = r.n.core.router_ctx().limiter.waiting_keys();
    assert!(released.contains(&r.poisoned.limiter.key().to_string()), "its key: {released:?}");
    r.serves_the_others().await;
}

/// A park that panics behind a closed gate is armed with the rest once the
/// node's own endpoint reads ready.
#[tokio::test(start_paused = true)]
async fn a_call_whose_park_panicked_waits_for_the_gate_with_the_rest() {
    let r = Restart::probed(PanicsAt::times(Step::Placed, "poisoned", 1)).await;
    r.n.membership.set_conditions("w0", false, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    r.reclaim().await;
    assert!(r.all_parked(), "the partition reads parked");
    let state = &r.n.core.router_ctx().state;
    assert!(state.is_parked(&r.poisoned.call_ref), "parked behind the gate");
    r.n.membership.set_conditions("w0", true, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(r.armed(&r.poisoned), "armed once the gate opens");
    r.hang_up(&r.poisoned).await;
    r.serves_the_others().await;
}
