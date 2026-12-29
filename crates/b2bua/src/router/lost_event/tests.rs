//! What an event whose intake panicked is owed when its call is not simply
//! here: another worker's, gone, or held by a turn.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_message::SipRequest;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::settle;
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{
    answered, heard, invite, node, node_probed, src, Node, NODE_SIP_ADDR,
};
use crate::router::txn_event::Arrival;
use crate::store::CallTopology;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics as the router takes any datagram in, and, `twice`, again as it
/// judges what the lost one is owed.
struct PanicsOnDatagrams {
    twice: bool,
}

impl TurnProbe for PanicsOnDatagrams {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let picked = match step {
            SharedStep::Event(CallEvent::Sip { .. }) => true,
            SharedStep::Lost(_) => self.twice,
            _ => false,
        };
        assert!(!picked, "probe: panic as an event is taken in or settled");
    }
}

/// Node `w1`, which panics on every datagram, `twice` or once.
async fn panicking(net: &SimulatedSignalingNetwork, twice: bool) -> Node {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let probes = TurnProbes::new(Arc::new(PanicsOnDatagrams { twice }));
    node_probed(net, "w1", decision, |_| {}, Vec::new(), probes).await
}

/// The finals the node sends to `invite` and to its second copy.
async fn finals_to(net: &SimulatedSignalingNetwork, invite: &SipRequest) -> Vec<String> {
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let to = SocketAddr::from(NODE_SIP_ADDR);
    for _ in 0..2 {
        caller.send_to(invite.image(), to).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut lines = heard(caller.as_ref(), Duration::from_millis(100)).await;
    lines.retain(|line| !line.starts_with("SIP/2.0 1"));
    lines
}

/// The INVITE a proxy placed on another worker is a copy of a call that worker
/// may serve: it is left for the caller to send again, not refused here.
#[tokio::test(start_paused = true)]
async fn the_invite_of_another_worker_s_call_is_not_refused() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = panicking(&net, false).await;
    let other = finals_to(&net, &invite("w0", "w2", "placed")).await;
    assert!(other.is_empty(), "nothing is sent: {other:?}");
    assert_eq!(n.metrics.handler_panics_total(), 2, "the second copy is a first arrival");
}

/// Nor is a copy of an INVITE admitted here and still waiting for its turn,
/// which answers it.
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_waiting_invite_is_not_refused() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = panicking(&net, false).await;
    let waiting = answered("w1", "w2", "waiting").call_ref;
    let waiting = n.core.router_ctx().unborn.admit(&waiting, 1, None);
    let copy = invite("w1", "w2", "waiting");
    let finals = finals_to(&net, &copy).await;
    assert!(finals.is_empty(), "nothing is sent: {finals:?}");
    drop(waiting);
    let own = finals_to(&net, &copy).await;
    assert!(own[0].starts_with("SIP/2.0 503"), "a new call's is refused: {own:?}");
}

/// An INVITE that panics again as its loss is judged is refused on what it
/// states alone, so no caller waits for ever; its next copy meets that final.
#[tokio::test(start_paused = true)]
async fn an_invite_whose_settling_panics_too_is_refused() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = panicking(&net, true).await;
    let finals = finals_to(&net, &invite("w1", "w2", "twice")).await;
    assert!(!finals.is_empty(), "the caller is answered");
    assert!(finals.iter().all(|f| f.starts_with("SIP/2.0 503")), "refused: {finals:?}");
    let panics = n.metrics.handler_panics_total();
    assert_eq!(panics, 2, "the first copy alone is taken in, panicking twice");
}

pub(super) fn cancelled(cid: &str) -> CallEvent {
    CallEvent::Cancelled {
        call_id: format!("{cid}@10.0.0.9"),
        from_tag: "alicetag".into(),
        invite_cseq: Some(1),
        in_dialog: false,
        headers: Vec::new(),
        to_tag: None,
        at_ms: 0,
        home: Default::default(),
        peer: None,
        zone: None,
    }
}

/// The CANCEL of an INVITE whose call is no longer here goes to a turn that
/// finds none, and leaves nothing.
#[tokio::test(start_paused = true)]
async fn a_lost_cancel_naming_no_call_here_leaves_nothing() {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    let call_ref =
        super::resolve(ctx, &cancelled("gone"), None).call_ref.expect("a callRef of ours");
    settle(ctx, cancelled("gone"), &Arrival::default(), None).await;
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.reaper_verdicts_total(), 0, "no call is here");
    assert!(!ctx.dispatcher.has_queue(&call_ref), "no queue is left behind");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert_eq!(ctx.state.setup_cancelled_count(), 0, "no mark is left behind");
}

fn raised(call_ref: &str) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call_ref.to_string(),
        topic: "raised".into(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// The lost event may be the answer to the call's admit: its key is released
/// though its record owed no release.
#[tokio::test(start_paused = true)]
async fn the_call_a_lost_event_ends_releases_its_key() {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    let call = answered("w0", "w1", "counted");
    assert!(call.limiter.owed_release().is_none(), "no admit is recorded");
    ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 0)));
    settle(ctx, raised(&call.call_ref), &Arrival::default(), None).await;
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(!ctx.state.contains(&call.call_ref), "the call is ended");
    assert_eq!(ctx.limiter.waiting_keys(), [call.limiter.key().to_string()]);
    assert_eq!(n.metrics.handler_panics_total(), 0, "the settling panicked nowhere");
}

/// A lost event of a call whose lock a turn holds is settled once that turn
/// lets go, and the caller of the settling does not wait for it.
#[tokio::test(start_paused = true)]
async fn a_lost_event_waits_for_its_call_s_turn_aside() {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    let call = answered("w0", "w1", "held");
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, Some(CallTopology::new("w0", "w1", 1, 0)));
    let held = ctx.state.lock(&call_ref).await;
    let arrival = Arrival::default();
    let settling = settle(ctx, raised(&call_ref), &arrival, None);
    let settled = tokio::time::timeout(Duration::from_secs(1), settling).await;
    assert!(settled.is_ok(), "the settling waits for no turn");
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.reaper_verdicts_total(), 0, "the turn runs on");
    drop(held);
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.reaper_verdicts_total(), 1, "then the call is ended");
}
