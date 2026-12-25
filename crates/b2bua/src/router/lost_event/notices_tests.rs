//! A notice the router raises itself for a call's own turn, lost on its way
//! there (ADR-0051 §5): the turn has it all the same, and no other party of
//! the call hears of the loss.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::codec::MsgpackCodec;
use call::{Call, CallModelState, TerminationCause};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{answered, heard, node_probed, src, Node};
use crate::router::{dropped_on_delete, flush_turn, quiesced, stand_down, PrimaryWrite};
use crate::store::{envelope, CallStore, CallTopology, Enveloped, PartitionRole, PutOpts};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics once, when `armed`, as the router takes one of its own notices in.
struct PanicsOnANotice {
    armed: AtomicBool,
}

impl TurnProbe for PanicsOnANotice {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let notice = matches!(step, SharedStep::Event(CallEvent::InternalEvent { .. }));
        let picked = notice && self.armed.swap(false, Ordering::SeqCst);
        assert!(!picked, "probe: panic on a notice");
    }
}

/// A node serving an answered call of `w0`'s, and that call's caller: `w0`
/// itself, or `w1` with a takeover copy.
struct Scene {
    n: Node,
    caller: Box<dyn UdpEndpoint>,
    call: Call,
}

impl Scene {
    async fn on(ordinal: &str, panics: bool) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
        let probes = TurnProbes::new(Arc::new(PanicsOnANotice { armed: AtomicBool::new(panics) }));
        let n = node_probed(&net, ordinal, decision, |_| {}, Vec::new(), probes).await;
        let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        n.membership.add(topology::Peer::new("w0", "w0"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let call = answered("w0", "w1", "served");
        let state = &n.core.router_ctx().state;
        state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 1)));
        if ordinal == "w1" {
            state.mark_takeover(&call.call_ref);
        }
        Self { n, caller, call }
    }

    /// The notice did its work, lost on its way or not: the copy is gone with
    /// nothing sent.
    async fn assert_gone_silently(&self, panics: bool) {
        let lines = heard(self.caller.as_ref(), Duration::from_secs(2)).await;
        assert!(lines.is_empty(), "panics {panics}: the caller hears nothing: {lines:?}");
        let caught = self.n.metrics.handler_panics_total();
        assert_eq!(caught, u64::from(panics), "the notice's intake");
        let ctx = self.n.core.router_ctx();
        assert!(!ctx.state.contains(&self.call.call_ref), "panics {panics}: the copy is gone");
        assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_self_release_sheds_the_copy_alone() {
    for panics in [false, true] {
        let s = Scene::on("w1", panics).await;
        let notice = quiesced::notice(s.call.call_ref.clone());
        let _ = s.n.core.router_ctx().reentry_tx.send(notice);
        s.assert_gone_silently(panics).await;
        assert!(s.n.cdr.snapshot().is_empty(), "the CDR is the primary's");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_stand_down_releases_the_copy_alone() {
    for panics in [false, true] {
        let s = Scene::on("w1", panics).await;
        let deleted = PrimaryWrite::Delete(Some(s.call.incarnation().to_string()));
        stand_down::offer(s.n.core.router_ctx(), s.call.call_ref.clone(), deleted).await;
        s.assert_gone_silently(panics).await;
        assert!(s.n.cdr.snapshot().is_empty(), "the CDR is the primary's");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_discharge_by_the_backup_drops_the_live_copy_alone() {
    for panics in [false, true] {
        let s = Scene::on("w0", panics).await;
        let deleted = Some(s.call.incarnation().to_string());
        let ctx = s.n.core.router_ctx();
        dropped_on_delete::offer(ctx, s.call.call_ref.clone(), deleted).await;
        s.assert_gone_silently(panics).await;
        assert!(s.n.cdr.snapshot().is_empty(), "the CDR is the backup's");
    }
}

/// The notice of an ending the backup flushed, lost: the ending is met, its
/// one CDR written.
#[tokio::test(start_paused = true)]
async fn a_lost_reconcile_still_meets_the_backup_s_ending() {
    for panics in [false, true] {
        let s = Scene::on("w0", panics).await;
        let mut ended = s.call.clone();
        call::testkit::stage_leg(&mut ended.a_leg, call::LegState::Terminated);
        ended.state = CallModelState::Terminated;
        call::helpers::record_termination(&mut ended, 0, TerminationCause::RemoteBye, None);
        let r = &s.call.call_ref;
        let flushed = Enveloped::new(ended, Some(CallTopology::new("w0", "w1", 1, 2)));
        let body = envelope::encode(&MsgpackCodec::new(), flushed.topology.as_ref(), &flushed.call)
            .unwrap();
        let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
        s.n.store.put_call(pri, "w0", r, body, &[], 60_000, 1, 2, &opts).await.unwrap();
        flush_turn::offer_reconcile(s.n.core.router_ctx(), r.clone()).await;
        s.assert_gone_silently(panics).await;
        let cdrs = s.n.cdr.snapshot();
        let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
        assert_eq!(causes, [Some(TerminationCause::RemoteBye)], "panics {panics}");
    }
}
