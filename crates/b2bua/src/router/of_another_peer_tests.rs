//! What another authenticated peer than a call's own sends it, judged against the
//! call resident, against the INVITE that waits to open it, and in the call's turn
//! (ADR-0087).

use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::timers::TRYING_BOUND;
use sip_txn::TxnSeed;

use super::off_wire;
use super::process::process;
use super::resolve::resolve;
use super::sender::Sender;
use super::test_support::{answered, caller_bye, heard, invite, node, node_on, src, Node};
use super::unrestored::{judge, Judged};
use super::wrong_home::{refused, refused_in_turn};
use crate::store::CallTopology;

/// A node, and an answered call of `box7` it does not hold yet.
async fn node_and_call() -> (Node, Call) {
    let mut call = answered("w0", "w1", "of-peers");
    call.a_leg.peer = Some(Box::new(call::LegPeer::named("box7")));
    (node("w0").await, call)
}

fn hold(n: &Node, call: &Call) {
    let placed = Some(CallTopology::new("w0", "w1", 1, 0));
    n.core.router_ctx().state.create(call.clone(), placed);
}

/// `raw` as `peer` sent it.
fn sent_by(peer: Option<&str>, raw: &[u8]) -> CallEvent {
    let mut event = CallEvent::sip(CustomParser::new().parse(raw).expect("SIP"), src());
    if let CallEvent::Sip { peer: whose, .. } = &mut event {
        *whose = peer.map(Arc::from);
    }
    event
}

/// The report of the CANCEL `peer` sent for the INVITE of `call`.
fn cancelled_by(peer: Option<&str>, call: &Call) -> CallEvent {
    CallEvent::Cancelled {
        home: 0,
        call_id: call.a_leg.call_id.clone(),
        from_tag: "alicetag".into(),
        invite_cseq: Some(1),
        in_dialog: false,
        headers: Vec::new(),
        to_tag: None,
        at_ms: 0,
        peer: peer.map(Arc::from),
        zone: None,
    }
}

/// What a call not resident as it arrived could not tell, its turn does.
#[tokio::test(start_paused = true)]
async fn a_turn_refuses_what_another_peer_sent_its_call() {
    let (n, call) = node_and_call().await;
    let ctx = n.core.router_ctx();
    for (peer, is_refused) in [(Some("box7"), false), (Some("box8"), true), (None, true)] {
        for event in [sent_by(peer, &caller_bye(&call)), cancelled_by(peer, &call)] {
            let before = n.metrics.another_peer_requests_total();
            let res = resolve(ctx, &event, None);
            let refused = refused_in_turn(ctx, (&event, false), &res, &call).await;
            assert_eq!(refused, is_refused, "{peer:?}");
            let counted = n.metrics.another_peer_requests_total() - before;
            assert_eq!(counted, u64::from(is_refused), "{peer:?}");
        }
    }
}

/// The turn that finds the call judges the message before anything else reads it.
#[tokio::test(start_paused = true)]
async fn a_bye_of_another_peer_ends_nothing_in_its_turn() {
    let (n, call) = node_and_call().await;
    hold(&n, &call);
    let ctx = n.core.router_ctx();
    for (peer, ends) in [(Some("box8"), false), (Some("box7"), true)] {
        let event = sent_by(peer, &caller_bye(&call));
        let mut res = resolve(ctx, &event, None);
        assert_eq!(process(ctx, &event, false, &mut res, None).await, ends, "{peer:?}");
        let is_up = ctx.state.resident(&call.call_ref).is_some_and(|held| {
            held.a_leg.state() == call::LegState::Confirmed && held.state == call.state
        });
        assert_eq!(is_up, !ends, "{peer:?}");
    }
}

/// An INVITE that waits to open its call is ended by the CANCEL of its own peer,
/// and by no other's; so is it once its call is born.
#[tokio::test(start_paused = true)]
async fn a_cancel_of_another_peer_is_refused_before_the_call_is_born() {
    let (n, call) = node_and_call().await;
    let ctx = n.core.router_ctx();
    let held = ctx.unborn.admit(&call.call_ref, 1, Some(&Arc::from("box7")));
    for (peer, is_refused) in [(Some("box7"), false), (Some("box8"), true), (None, true)] {
        let event = cancelled_by(peer, &call);
        let res = resolve(ctx, &event, None);
        assert_eq!(refused(ctx, (&event, false), &res, &call.call_ref).await, is_refused);
        assert_eq!(
            super::admit::cancelled_here(ctx, &call.call_ref, 1, Sender::of(peer, None)),
            !is_refused
        );
    }
    drop(held);
    hold(&n, &call);
    for (peer, is_its_own) in [(Some("box7"), true), (Some("box8"), false), (None, false)] {
        let is_here = super::admit::cancelled_here(ctx, &call.call_ref, 1, Sender::of(peer, None));
        assert_eq!(is_here, is_its_own, "once born, {peer:?}");
    }
}

/// Its two answers are the layer's to give, and are waited for by no one.
#[tokio::test(start_paused = true)]
async fn a_refused_cancel_is_answered_at_once() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("binds");
    let (_, call) = node_and_call().await;
    hold(&n, &call);
    let ctx = n.core.router_ctx();
    let request = invite("w0", "w1", "of-peers");
    let cancel = String::from_utf8(request.image().to_vec()).expect("text");
    let cancel = cancel.replace("INVITE", "CANCEL");
    let seed = TxnSeed::ServerInvite { request, to_tag: None, provisional: None, leg_id: None };
    assert_eq!(ctx.txn.seed(&call.call_ref, vec![seed]).await.expect("open"), 1);

    let to = super::test_support::NODE_SIP_ADDR.into();
    caller.send_to(cancel.as_bytes(), to).await.expect("sent");
    let answers = heard(&*caller, Duration::from_millis(TRYING_BOUND / 2)).await;
    assert_eq!(answers, ["SIP/2.0 200 OK", "SIP/2.0 487 Request Terminated"]);
    assert_eq!(n.metrics.another_peer_requests_total(), 1);
    assert!(ctx.state.contains(&call.call_ref));
}

/// A copy of the INVITE of a call is its peer's: another's is a request of its own,
/// refused, and leaves the call's transactions alone.
#[tokio::test(start_paused = true)]
async fn the_invite_of_a_call_is_copied_by_its_peer_alone() {
    let (n, call) = node_and_call().await;
    hold(&n, &call);
    let ctx = n.core.router_ctx();
    let copy = invite("w0", "w1", "of-peers");
    for (peer, is_a_copy) in [(Some("box7"), true), (Some("box8"), false), (None, false)] {
        let event = sent_by(peer, copy.image());
        let mut turn = off_wire::scope(ctx);
        let judged = judge(
            ctx,
            &call.call_ref,
            (&copy, (0, Sender::of(peer, None))),
            false,
            &event,
            &mut turn,
        );
        assert_eq!(matches!(judged.await, Judged::Left), is_a_copy, "{peer:?}");
    }
}

/// The budget of a Call-ID is one peer's: its trip ends the calls that peer holds under
/// it, by its caller's tag alone where no transaction named the call.
#[tokio::test(start_paused = true)]
async fn a_trip_ends_the_calls_of_the_peer_that_spent_the_budget_alone() {
    let (n, call) = node_and_call().await;
    hold(&n, &call);
    let ctx = n.core.router_ctx();
    let trip = |peer: Option<&str>| sip_txn::CallIdBudgetTrip {
        call_id: call.a_leg.call_id.clone(),
        peer: peer.map(|name| sip_net::stream::PeerName::new(name).expect("a name")),
        zone: None,
        home: sip_txn::HomeId::FIRST,
        caller_tags: vec![call.a_leg_invite.from_tag.clone()],
        call_refs: Vec::new(),
    };
    for (peer, trips) in [(Some("box8"), 0), (None, 0), (Some("box7"), 1)] {
        super::message_budget::end_calls_holding(ctx, &trip(peer));
        assert_eq!(n.metrics.message_budget_trips(), trips, "{peer:?}");
    }
}

/// So with a trust zone: what another spends under a Call-ID ends no call.
#[tokio::test(start_paused = true)]
async fn a_trip_ends_the_calls_of_the_zone_that_spent_the_budget_alone() {
    let (n, mut call) = node_and_call().await;
    call.a_leg.peer = None;
    call.a_leg.zone = Some("core".into());
    hold(&n, &call);
    let ctx = n.core.router_ctx();
    for (zone, trips) in [("edge", 0), ("core", 1)] {
        let trip = sip_txn::CallIdBudgetTrip {
            call_id: call.a_leg.call_id.clone(),
            peer: None,
            zone: sip_net::stream::TrustZone::new(zone).ok(),
            home: sip_txn::HomeId::FIRST,
            caller_tags: vec![call.a_leg_invite.from_tag.clone()],
            call_refs: vec![call.call_ref.clone()],
        };
        super::message_budget::end_calls_holding(ctx, &trip);
        assert_eq!(n.metrics.message_budget_trips(), trips, "{zone}");
    }
}
