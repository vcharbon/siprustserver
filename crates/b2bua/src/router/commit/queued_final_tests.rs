//! A call that ends with its caller's non-2xx still unsent keeps its ended
//! body at the backup until that final left, whichever turn queued it
//! (ADR-0055 §3).

use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use repl_net::frame::{Partition, Watermark};
use sip_message::SipResponse;

use super::{commit_turn, push, TurnEntry, TurnKind};
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};
use crate::router::off_wire::scope;
use crate::router::test_support::{answered, given_up, node, src, Node};
use crate::rules::invariants::{enforce, finalize, UnansweredCaller};
use crate::store::{CallTopology, PartitionRole};

/// The backup of the test's call: it reports nothing until told to.
const PEER: &str = "w1";

/// What the earlier turns of the call left queued behind the backup's report.
enum Queued {
    Nothing,
    /// An entry with no final.
    Another,
    /// The entry of this final to the caller's INVITE.
    HerFinal(Box<SipResponse>),
}

/// A node that serves `call`, live, with the entry `queued` states.
async fn serving(call: &Call, queued: Queued) -> (Node, Box<dyn std::any::Any + Send>) {
    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let log = node.store.changelog();
    let serving = log.serving(PEER, Partition::Bak);
    log.note_applied(PEER, None, Partition::Bak, Watermark::new(log.head().gen, 0));
    ctx.state.create(call.clone(), Some(CallTopology::new("w0", PEER, 1, 0)));
    let guard = ctx.state.lock(&call.call_ref).await;
    assert!(ctx.state.write(&guard, call.clone()), "the call is logged for its backup");
    let outbound = match queued {
        Queued::Nothing => None,
        Queued::Another => Some(Vec::new()),
        Queued::HerFinal(refusal) => Some(vec![to_the_caller(*refusal)]),
    };
    if let Some(outbound) = outbound {
        let (call_ref, landed) = (&call.call_ref, Arc::new(call.clone()));
        let mark = ((1, 0), true, TurnKind::on_request());
        push(&ctx, call_ref, TurnEntry::new(&ctx, call_ref, landed, 0, outbound, mark)).await;
        assert_eq!(ctx.outboxes.depth(), 1, "the earlier turn's entry waits");
    }
    drop(guard);
    (node, Box::new(serving))
}

/// `refusal` sent to the caller's INVITE.
fn to_the_caller(refusal: SipResponse) -> OutboundSipEffect {
    OutboundSipEffect {
        label: refusal.status().to_string(),
        body: OutboundBody::Response(refusal),
        mode: OutboundTxnMode::ServerResponse,
        destination: (src().ip().to_string(), src().port()),
        leg_id: Some("a".into()),
        provenance: Provenance::Authored,
        from_leg: None,
    }
}

/// Ends `call` by a turn of `trigger` that sends nothing of its own. Whether
/// its body is stored for the backup while an entry waits, and once none does.
async fn stored_as_it_ends(call: Call, trigger: Option<CallEvent>, queued: Queued) -> (bool, bool) {
    let waiting = 1 + usize::from(!matches!(queued, Queued::Nothing));
    let (node, _serving) = serving(&call, queued).await;
    let (ctx, call_ref) = (node.core.router_ctx().clone(), call.call_ref.clone());
    let stored = || {
        let held = node.store.scan_call_refs(PartitionRole::Primary, "w0");
        held.contains(&call_ref)
    };
    let ending = tokio::spawn({
        let (ctx, call_ref) = (ctx.clone(), call_ref.clone());
        async move {
            let guard = ctx.state.lock(&call_ref).await;
            let forced = finalize(crate::reaper::discharge_result(call.clone(), 0));
            let (told, mut turn) = (UnansweredCaller::Leave, scope(&ctx));
            let result = enforce(&ctx.obligations, &call, forced, 0, told, &mut turn.notes);
            commit_turn(&ctx, &guard, result, 0, &"the last turn", trigger.as_ref(), None).await
        }
    });
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(ctx.outboxes.depth(), waiting, "the last turn's entry waits");
    let kept = stored();
    assert!(ending.await.expect("the turn ends"), "the turn landed");
    assert_eq!(node.cdr.snapshot().len(), 1, "one CDR");
    assert!(!ctx.state.contains(&call_ref), "the call left");
    (kept, stored())
}

/// A live call whose caller's INVITE holds its non-2xx, returned with it.
fn refused() -> (Call, SipResponse) {
    given_up("w0", PEER, "queued-final@unit", CallModelState::Active)
}

#[tokio::test(start_paused = true)]
async fn a_final_an_earlier_turn_queued_keeps_the_ended_body_until_it_left() {
    let (call, refusal) = refused();
    let kept = stored_as_it_ends(call, None, Queued::HerFinal(Box::new(refusal))).await;
    assert_eq!(kept, (true, false));
}

#[tokio::test(start_paused = true)]
async fn the_487_of_the_last_turns_own_cancel_keeps_the_ended_body_until_it_left() {
    let (call, _) = refused();
    let cancel = CallEvent::Cancelled {
        home: 0,
        call_id: call.a_leg.call_id.clone(),
        from_tag: call.a_leg_invite.from_tag.clone(),
        invite_cseq: Some(1),
        in_dialog: false,
        headers: vec![],
        to_tag: None,
        at_ms: 0,
        peer: None,
        zone: None,
    };
    assert_eq!(stored_as_it_ends(call, Some(cancel), Queued::Nothing).await, (true, false));
}

#[tokio::test(start_paused = true)]
async fn an_answered_call_keeps_no_body_past_its_end() {
    let call = answered("w0", PEER, "queued-2xx@unit");
    assert_eq!(stored_as_it_ends(call, None, Queued::Another).await, (false, false));
}

#[tokio::test(start_paused = true)]
async fn a_final_that_left_keeps_no_body_past_the_calls_end() {
    for queued in [Queued::Nothing, Queued::Another] {
        let (call, _) = refused();
        assert_eq!(stored_as_it_ends(call, None, queued).await, (false, false));
    }
}
