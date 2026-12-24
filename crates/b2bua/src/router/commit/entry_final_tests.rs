//! The final of a caller's initial INVITE an outbox entry carries, when a step
//! of that entry panics: whether the entry sends it again from the record, by
//! what the record reads, whose call it is, and why the entry left.

use std::sync::Arc;

use call::CallModelState;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::super::TurnKind;
use super::TurnEntry;
use crate::decision::ScriptedDecisionEngine;
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};
use crate::router::test_support::{first_final, given_up, node_probed, src};
use crate::turn_probe::{EntryStep, Hold, Released, TurnMark, TurnProbe, TurnProbes};

/// Panics on every message, and on every ACK released.
struct SendsPanic;

impl TurnProbe for SendsPanic {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _: &str, _: &str) -> Option<Hold> {
        panic!("probe: panic on a send")
    }

    fn entry_step(&self, _: &str, _: &str, step: EntryStep) {
        assert!(step != EntryStep::Ack, "probe: panic on an ACK");
    }
}

/// What the panicking entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    /// The caller's 408.
    HerFinal,
    /// The ACK of a callee's final, an earlier entry having sent her 408.
    AnAck,
    /// Both.
    HerFinalAndAnAck,
}

/// The final the caller hears once an entry `holds` as given, left as
/// `released`, panicked on `w0`, its call `pri`'s and its record reading
/// `state`. The call's lock is held, so the verdict the panic draws, which
/// sends her the final too, does not run.
async fn heard(pri: &str, state: CallModelState, released: Released, holds: Holds) -> Option<u16> {
    let net = SimulatedSignalingNetwork::new(1);
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(SendsPanic));
    let node = node_probed(&net, "w0", decision, |_| {}, Vec::new(), probes).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = node.core.router_ctx().clone();
    let bak = if pri == "w0" { "w1" } else { "w0" };
    let (call, timeout) = given_up(pri, bak, "entry-final@unit", state);
    let call_ref = call.call_ref.clone();
    ctx.state.create(call.clone(), None);
    if pri != "w0" {
        ctx.state.mark_takeover(&call_ref);
    }
    let final_ = OutboundSipEffect {
        body: OutboundBody::Response(timeout),
        mode: OutboundTxnMode::ServerResponse,
        destination: (src().ip().to_string(), src().port()),
        label: "408".into(),
        leg_id: Some("a".into()),
        provenance: Provenance::Authored,
        from_leg: None,
    };
    let ack = Some("z9hG4bK-refused".to_string());
    let (outbound, ack) = match holds {
        Holds::HerFinal => (vec![final_], None),
        Holds::AnAck => (Vec::new(), ack),
        Holds::HerFinalAndAnAck => (vec![final_], ack),
    };
    let mark = ((1, 0), true, TurnKind::on_request());
    let entry =
        TurnEntry { ack, ..TurnEntry::new(&ctx, &call_ref, Arc::new(call), 0, outbound, mark) };
    let guard = ctx.state.lock(&call_ref).await;
    entry.run(released).await;
    let status = first_final(caller.as_ref()).await;
    drop(guard);
    assert_eq!(node.metrics.handler_panics_total(), 1, "the panic is counted once");
    status
}

#[tokio::test(start_paused = true)]
async fn an_owners_entry_sends_the_final_again_whatever_the_record_reads() {
    use CallModelState::{Active, Terminated, Terminating};
    for state in [Active, Terminating, Terminated] {
        for released in [Released::AtOnce, Released::Capped, Released::CallReleased] {
            let status = heard("w0", state, released, Holds::HerFinal).await;
            assert_eq!(status, Some(408), "{state:?} {released:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_live_copys_entry_leaves_the_final_to_its_primary() {
    let live = CallModelState::Terminating;
    assert_eq!(heard("w1", live, Released::AtOnce, Holds::HerFinal).await, None);
}

#[tokio::test(start_paused = true)]
async fn an_ended_copys_entry_sends_the_final_again() {
    let ended = CallModelState::Terminated;
    assert_eq!(heard("w1", ended, Released::AtOnce, Holds::HerFinal).await, Some(408));
}

#[tokio::test(start_paused = true)]
async fn a_superseded_entry_sends_no_final() {
    for state in [CallModelState::Terminating, CallModelState::Terminated] {
        let holds = Holds::HerFinalAndAnAck;
        let status = heard("w0", state, Released::Superseded, holds).await;
        assert_eq!(status, None, "{state:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_entry_without_the_final_does_not_send_it_again() {
    for state in [CallModelState::Terminating, CallModelState::Terminated] {
        let status = heard("w0", state, Released::AtOnce, Holds::AnAck).await;
        assert_eq!(status, None, "{state:?}: its own entry sent it");
    }
}
