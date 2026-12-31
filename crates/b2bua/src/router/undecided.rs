//! A call materialised with no message to serve — a departed peer's call the
//! departure sweep or a proxy's dead verdict takes over, or this node's own
//! call reclaimed after a restart — whose routing decision never answered: the
//! request for it died with the node that sent it. The node now serving the
//! call asks the decision again (ADR-0047 D4) on a turn of the call's own, so
//! the sweep does not wait on its round trip: the initial consult runs on the
//! materialised call, its caller's INVITE rebuilt from the record, and answers
//! her through the INVITE server transaction the materialisation seeded. A
//! re-ask that starts past the start bound, counted from the INVITE's receipt
//! the record states, asks nothing and refuses her the bare 503 (ADR-0070):
//! the node cannot tell whether her 100 left, and a caller that heard none
//! may have been failed over already; one inside it sends her a 100 before it
//! asks. A re-ask on a node that does not hold the generation the call pinned
//! asks nothing either: the bare 503, counted (ADR-0076 §6). The
//! route's admit is numbered above every change the call reserved before, the
//! counter having moved to its next epoch on the restore, so the limiter
//! checks it net of what the key holds and counts the call once. A call whose
//! caller CANCELed the setup during its consult ([`Call::setup_cancelled`])
//! holds no applied decision, possibly none at all; her 487 either left
//! already or leaves on the seeded transaction when she repeats her CANCEL.
//! It ends under her cancel, its CDR stating it, with nothing on the wire. A node whose endpoint
//! left the slice asks nothing and refuses the caller 503, as it refuses a
//! decision it does not apply (ADR-0047 D6). One owner acts on the answer
//! (ADR-0047 D7): a takeover copy whose call's primary wrote the call since
//! the copy was made — a restarted primary's reclaim, which asks the decision
//! itself — applies nothing and stands down on that write. A re-ask past a
//! per-call cap fails as the initial INVITE's turn does (ADR-0057 §4). Every
//! restored copy of an undecided call owes its limiter key's release
//! ([`owe_unrecorded_admit`]), so each of these ends frees what the first
//! owner's admit may have counted.

use std::sync::Arc;
use std::time::Duration;

use call::{Call, CallModelState};
use sip_message::SipRequest;
use tokio::time::Instant;

use super::cancel_in_consult::consult_writing_its_cancel;
use super::off_wire;
use super::pinned::{Missing, TurnConfig};
use super::runaway::{commit_counted, counted_own};
use super::turn_mark::TurnKind;
use super::RouterCtx;
use crate::caps::{hold, Checked, Gauge};
use crate::effects::HandlerResult;
use crate::initial_consult::{handle_initial_invite, Consulted};
use crate::rules::invariants::{enforce, finalize, UnansweredCaller};
use crate::rules::lifecycle_delivery::{close_turn, TurnStart};
use crate::rules::ActionExecutor;
use crate::setup_budget::SetupBudget;
use crate::store::TurnGuard;
use crate::turn_probe::{SharedStep, TurnPoint};
use crate::undecided::Settled;
use b2bua_sdk::event::CallEvent;

/// The topic of the re-ask notice, an internal event the router raises itself
/// and its turn consumes before any rule reads it.
pub(super) const TOPIC: &str = "undecided-reask";
/// That notice's outcome when the call ends asking nothing; empty when its
/// decision is asked again.
const ENDS: &str = "ends";

/// Whether `call` is still waiting on its first routing decision: live, the
/// caller unanswered, no decision applied, nothing dialled.
pub(crate) fn is_undecided(call: &Call) -> bool {
    call.state == CallModelState::Active
        && call.a_leg.invite_final_sent().is_none()
        && (call.decision_ordinal == 0 || call.setup_cancelled)
        && call.attempts.is_empty()
        && call.b_legs.is_empty()
}

/// Make the restored copy `call` owe its limiter key's release when it is
/// undecided ([`is_undecided`]): the node that created it may have sent the
/// initial route's admit after the creation write, and died before a write
/// recorded it. The release is keyed by the call and frees nothing the
/// limiter does not hold for it (ADR-0040 decision 6).
pub(super) fn owe_unrecorded_admit(call: &mut Call) {
    if is_undecided(call) {
        call.limiter.owe_release();
    }
}

/// Settle the undecided `call` this node just materialised with no message,
/// under the per-call lock its caller holds. `seeded` is what the
/// materialisation seeded: an undecided call names one transaction, the
/// caller's INVITE, so none seeded means another transaction here already
/// holds its branch — the caller's retransmission placed as a call of its own
/// — and an answer would reach that call's caller: the call then ends with
/// nothing on the wire, as does a setup the caller CANCELed, the call's own
/// record or its setup-CANCEL mark saying so, with the cancel's cause and
/// event. Otherwise its
/// decision is asked again on a turn of its own ([`reask_turn`]). A takeover
/// copy defers its CDR to the call's primary, a reclaim writes it
/// (ADR-0020 X3).
pub(super) async fn settle_undecided(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    mut call: Call,
    seeded: usize,
) {
    let call_ref = guard.call_ref();
    if asked_again(ctx, call_ref, &mut call, seeded) {
        return;
    }
    let now_ms = ctx.clock.now_ms();
    let mut turn = off_wire::scope(ctx);
    let before = call.clone();
    let answer = seeded > 0 && !call.setup_cancelled;
    let advertisement = &ctx.config.minted_final_advertisement;
    let (result, caller) =
        match crate::undecided::settle(call, answer, advertisement, &mut turn, now_ms) {
            Settled::Refused(result) => (result, off_wire::Caller::Answer),
            Settled::Ended(result) => (result, off_wire::Caller::Leave),
        };
    tracing::info!(
        node = observe::node(),
        call_ref,
        call_id = %before.a_leg.call_id,
        answered = matches!(caller, off_wire::Caller::Answer),
        "undecided call settled"
    );
    let ending = off_wire::Ending::Built { before: &before, result, turn: Box::new(turn) };
    let label = &"the settle of an undecided call";
    off_wire::end(ctx, guard, ending, caller, now_ms, label).await;
}

/// [`settle_undecided`] for the router loop, which waits on nothing: a call
/// that ends does so on a turn of its own ([`settle_turn`]), its ending's
/// write and send held while its backup catches up (ADR-0045 item 12), and
/// the loop is what reads that the backup did.
pub(super) fn settle_off_the_loop(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    mut call: Call,
    seeded: usize,
) {
    if !asked_again(ctx, call_ref, &mut call, seeded) {
        let _ = ctx.reentry_tx.send(notice(&call, ENDS, serde_json::json!(seeded)));
    }
}

/// Ask the decision of the undecided `call` again on a turn of its own, when
/// its caller still waits on a transaction here (`seeded`) and the node's
/// endpoint is in the slice; whether it did. A CANCEL the layer took for the
/// INVITE before the call was resident marked its setup: `call` reads
/// cancelled.
fn asked_again(ctx: &RouterCtx, call_ref: &str, call: &mut Call, seeded: usize) -> bool {
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Settle(call_ref));
    if ctx.state.is_setup_cancelled(call_ref, call.a_leg_invite.cseq) {
        call.setup_cancelled = true;
    }
    if seeded == 0 || call.setup_cancelled || ctx.readiness.left_the_slice() {
        return false;
    }
    tracing::info!(
        node = observe::node(),
        call_ref,
        call_id = %call.a_leg.call_id,
        "undecided call: its decision is asked again"
    );
    let _ = ctx.reentry_tx.send(notice(call, "", serde_json::Value::from(call.received_at)));
    true
}

/// The notice of `call`, its `payload` what `outcome` reads: its INVITE's
/// receipt for a re-ask, what the materialisation seeded for an ending.
fn notice(call: &Call, outcome: &str, payload: serde_json::Value) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call.call_ref.clone(),
        topic: TOPIC.to_string(),
        outcome: outcome.to_string(),
        payload,
        body: Vec::new(),
        incarnation: Some(call.incarnation().to_string()),
    }
}

/// What a [`notice`] asks of its call's turn.
#[derive(Clone, Copy)]
pub(super) enum Notice<'a> {
    /// Its decision asked again ([`reask_turn`]).
    Reask { call_ref: &'a str },
    /// Its ending ([`settle_turn`]).
    Ends { call_ref: &'a str, seeded: usize, incarnation: Option<&'a str> },
}

/// The [`notice`] `event` is, `None` for any other event.
pub(super) fn notice_of(event: &CallEvent) -> Option<Notice<'_>> {
    let CallEvent::InternalEvent { call_ref, topic, outcome, payload, incarnation, .. } = event
    else {
        return None;
    };
    if topic != TOPIC {
        return None;
    }
    if outcome != ENDS {
        return Some(Notice::Reask { call_ref });
    }
    let seeded = usize::from(payload.as_u64().is_some_and(|n| n > 0));
    Some(Notice::Ends { call_ref, seeded, incarnation: incarnation.as_deref() })
}

/// The turn of `notice`, a re-ask's under `budget`. An ending's is boxed: it
/// is rare, and the turn body that runs every event stays small.
pub(super) async fn notice_turn(ctx: &Arc<RouterCtx>, notice: Notice<'_>, budget: SetupBudget) {
    match notice {
        Notice::Reask { call_ref } => reask_turn(ctx, call_ref, budget).await,
        Notice::Ends { call_ref, seeded, incarnation } => {
            Box::pin(settle_turn(ctx, call_ref, seeded, incarnation)).await
        }
    }
}

/// The turn a [`Notice::Ends`] asks for: `call_ref` settled when it is still
/// the undecided call of `incarnation`, left as it is when it was ended or
/// decided meanwhile.
async fn settle_turn(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    seeded: usize,
    incarnation: Option<&str>,
) {
    {
        let guard = ctx.state.lock(call_ref).await;
        super::reclaim::meet_ahead(ctx, &guard).await;
        let call = ctx.state.peek(call_ref);
        let same = |c: &Call| is_undecided(c) && incarnation == Some(c.incarnation());
        if let Some(call) = call.filter(same) {
            settle_undecided(ctx, &guard, call, seeded).await;
        }
    }
    super::reclaim::deferred::release_if_left(ctx, call_ref).await;
}

/// The setup budget of the re-ask `event` names, `None` for any other event:
/// a budget of its own from now (ADR-0047 D4), its start bound counted from
/// the INVITE's receipt the call's record states (ADR-0070), so a re-ask
/// whose caller may have heard no 100 for longer than the bound dials no one.
pub(super) fn reask_budget(ctx: &RouterCtx, event: &CallEvent) -> Option<SetupBudget> {
    let Some(Notice::Reask { .. }) = notice_of(event) else { return None };
    let CallEvent::InternalEvent { payload, .. } = event else { return None };
    let received_at = payload.as_i64().unwrap_or(i64::MIN);
    let ago = ctx.clock.now_ms().saturating_sub(received_at).max(0);
    let ago = Duration::from_millis(ago.unsigned_abs());
    let budget = SetupBudget::from_receipt(Instant::now(), ctx.config.call_control_timeout());
    Some(budget.with_start_bound_since(ago, ctx.config.call_start_bound()))
}

/// The re-ask turn of `call_ref`, under its per-call lock: the resident call,
/// still undecided, is consulted as its initial INVITE's turn consults, under
/// the fresh `budget` its notice started, its caller sent a 100 first, and
/// the turn lands as that one does; past its start bound or the budget spent
/// before the turn ran, its caller is refused unasked with the bare 503 and
/// no one is dialled, and an INVITE refused on sight ([`crate::initial_invite::refused_on_sight`]) is
/// refused as its first owner refuses it, whose death between the call's
/// creation write and that refusal's left it undecided. A call
/// gone, decided meanwhile or whose setup the caller CANCELed asks nothing; a
/// copy its primary wrote over ([`primary_wrote_since`]) asks nothing, and
/// applies no answer that returns after that write. The turn closes at the
/// clock's reading after its consult, as the initial INVITE's does.
pub(super) async fn reask_turn(ctx: &Arc<RouterCtx>, call_ref: &str, budget: SetupBudget) {
    let guard = ctx.state.lock(call_ref).await;
    super::reclaim::meet_ahead(ctx, &guard).await;
    let Some(call) = ctx.state.peek(call_ref) else { return };
    let cseq = call.a_leg_invite.cseq;
    let cancelled = || ctx.state.is_setup_cancelled(call_ref, cseq);
    let asks_nothing = !is_undecided(&call) || call.setup_cancelled || cancelled();
    if asks_nothing || primary_wrote_since(ctx, call_ref).await {
        return;
    }
    let Ok(caller) = crate::rules::relay::rebuild_a_leg_invite(&call.a_leg_invite) else {
        return;
    };
    let now_ms = ctx.clock.now_ms();
    let turn = crate::turn_scope::TurnScope::of(ctx.id_gen.turn());
    let mut turn = turn.with_faults(ctx.wire_faults.snapshot());
    let topology = ctx.state.topology(call_ref);
    let owners = crate::store::envelope::owners(&ctx.relay_owner, topology.as_ref());
    // The INVITE as it arrived is in no record: a trace backfills its image.
    let wire = caller.image().to_vec();
    let (config, missing) = match ctx.config_of(&call) {
        Ok(config) => (config, false),
        Err(Missing) => (TurnConfig::Node(&ctx.config), true),
    };
    let refused = missing || budget.started_late() || budget.spent();
    let advertisement = &ctx.config.minted_final_advertisement;
    let on_sight = || {
        crate::initial_invite::refused_on_sight(&call, &caller, advertisement, now_ms).map(Box::new)
    };
    let (handled, recorded) = if missing {
        ctx.metrics.bump_config_generation_missing();
        (super::generation_missing::refused(ctx, call.clone(), &caller, now_ms), false)
    } else if refused {
        (super::initial_turn::refused_unavailable(ctx, call.clone(), &caller, now_ms), false)
    } else if let Some(refused) = on_sight() {
        (*refused, false)
    } else {
        trying_before_the_reask(ctx, &caller).await;
        let consult = handle_initial_invite(
            call.clone(),
            &caller,
            ctx.decision.as_ref(),
            &ctx.limiter,
            #[cfg(feature = "media")]
            crate::anchor::Anchoring::resumed(ctx),
            &config,
            &owners,
            &mut turn,
            &ctx.services,
            &wire,
            &ctx.clock,
            now_ms,
            budget,
            &cancelled,
        );
        match consult_writing_its_cancel(ctx, &guard, &call, &caller, consult).await {
            Consulted::Applied(handled) => (*handled, false),
            // The caller CANCELed during the round trip: the decision is recorded,
            // never applied, and her CANCEL's turn, queued behind this one, ends
            // the call and releases what the decision admitted.
            Consulted::Cancelled(decided) => {
                ctx.metrics.bump_decision_dropped_cancelled();
                let call = super::initial_turn::recorded_turn(&call, *decided);
                (HandlerResult { call, effects: crate::effects::HandlerEffects::new() }, true)
            }
        }
    };
    let handled = if !recorded && ctx.readiness.left_the_slice() {
        super::initial_turn::refused_after_leaving_the_slice(ctx, &call, &caller, handled, now_ms)
    } else {
        handled
    };
    if primary_wrote_since(ctx, call_ref).await {
        tracing::info!(
            node = observe::node(),
            call_ref,
            "undecided call: its primary reclaimed it, the answer is the primary's"
        );
        drop((handled, call, caller, turn, wire));
        if !refused {
            Box::pin(reach_unapplied(ctx, call_ref)).await;
        }
        return;
    }
    let advertisement = UnansweredCaller::Answer(&ctx.config.minted_final_advertisement);
    let enforced =
        enforce(&ctx.obligations, &call, finalize(handled), now_ms, advertisement, &mut turn.notes);
    let closed = {
        let closed_ms = ctx.clock.now_ms();
        let mut exec =
            ActionExecutor { config: &config, owners: &owners, turn: &mut turn, now_ms: closed_ms };
        close_turn(&ctx.rules, &TurnStart::unborn(), enforced, &mut exec)
    };
    let mut result =
        match hold(&ctx.config.caps, &Gauge::of(&call), Checked::All, &mut turn, closed) {
            Ok(result) => result,
            Err(tripped) => {
                // The record as it stands now, a cancel the consult wrote included.
                let safepoint = ctx.state.peek(call_ref);
                super::notes::drain_discarded(ctx, &mut turn);
                let fail = super::tripped::fail_turn(ctx, &guard, None, tripped, safepoint, now_ms);
                fail.await;
                return;
            }
        };
    // A decision another node may have asked.
    result.effects.reasked = !refused;
    let turn_label = &"the re-ask of an undecided call's decision";
    let counted = counted_own(ctx, result);
    commit_counted(ctx, &guard, counted, now_ms, turn_label, None, &mut turn).await;
}

/// Report at the turn-point seam the re-ask turn of `call_ref` that asked
/// the decision again, its caller sent her 100, and applies nothing, its
/// primary having written the call meanwhile: a turn that writes nothing.
async fn reach_unapplied(ctx: &RouterCtx, call_ref: &str) {
    let version = ctx.state.topology(call_ref).map_or((0, 0), |t| (t.gen, t.bak_gen));
    let kind = TurnKind::reasked();
    super::turn_mark::reach(ctx, call_ref, TurnPoint::Logged, version, false, kind, None).await;
}

/// Send the caller `caller` her 100 through the INVITE transaction the
/// materialisation seeded, as a re-ask inside its start bound asks
/// (ADR-0070): the node cannot tell whether the first owner's 100 left, and a
/// caller that heard none stops retransmitting before the callee rings. A
/// seed that sent a provisional already sends nothing.
async fn trying_before_the_reask(ctx: &RouterCtx, caller: &SipRequest) {
    let _ = ctx.txn.release_trying(caller).await;
}

/// Whether `call_ref` is a takeover copy whose primary wrote the call since
/// the copy was made: the replica here carries a primary counter past the
/// copy's, or the primary's delete removed it, the store burying the copy's
/// call (a reclaim that ended the call, its refusal past the start bound
/// among them).
async fn primary_wrote_since(ctx: &RouterCtx, call_ref: &str) -> bool {
    if !ctx.state.is_takeover(call_ref) {
        return false;
    }
    let Some(live) = ctx.state.topology(call_ref) else { return false };
    match ctx.state.peek_replica(call_ref).await {
        Ok((replica, _)) => replica.topology.is_some_and(|t| t.gen > live.gen),
        Err(_) => ctx
            .state
            .peek(call_ref)
            .is_some_and(|copy| ctx.state.buries(call_ref, copy.incarnation())),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod origin_tests;

#[cfg(all(test, feature = "media"))]
mod anchored_tests;
