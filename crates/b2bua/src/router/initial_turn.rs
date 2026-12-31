//! The initial-INVITE turn: the store-fault probe, the identity guard, then
//! the new call built and ruled.

use std::net::SocketAddr;
use std::sync::Arc;

use call::{Call, TerminationCause};
use sip_message::{SipMessage, SipRequest};
use sip_txn::HomeId;

use super::admit::UnbornCall;
use super::cancel_in_consult::consult_writing_its_cancel;
use super::commit::{behind_the_write, Rider};
use super::pinned::{Missing, TurnConfig};
use super::reply_to::reply_to;
use super::responses::{build_merged_482, build_unborn_500};
use super::sender::Sender;
use super::topology_cookie::topology_from_cookie;
use super::unrestored::{judge, Judged};
use super::RouterCtx;
use crate::admission::{class_of, Class};
use crate::caps::{Checked, Gauge, Tripped};
use crate::effects::{HandlerEffects, HandlerResult};
use crate::initial_consult::{cancelled_setup, handle_initial_invite, Consulted};
use crate::initial_invite::build_initial_call_as;
use crate::new_calls::Refusal;
use crate::repl::ReadinessState;
use crate::rules::lifecycle_delivery::{close_turn, TurnStart};
use crate::rules::ActionExecutor;
use crate::setup_budget::SetupBudget;
use crate::store::{StoreFaultPoint, TurnGuard};
use crate::turn_scope::TurnScope;
use b2bua_sdk::event::CallEvent;

/// Outcome of the initial-INVITE turn.
pub(super) enum Turn {
    /// Answered on a call still here, or left to the verdict that ends it,
    /// which keeps its per-call ephemera.
    Consumed,
    /// A final went on the wire and no call is here; the caller tears down
    /// the per-call ephemera this dispatch created (`release_orphan`: no
    /// store mutation, so no delete is propagated), which nothing else would.
    Shed,
    /// Admitted (or created-then-rejected): the handler result to commit.
    Result(Box<HandlerResult>),
    /// The turn crossed a per-call cap: its result is discarded and the call
    /// fails from the record its creation wrote, or a CANCEL during its
    /// consult (ADR-0057 §4).
    Tripped(Tripped),
}

/// The turn of the initial INVITE `event` carries: a copy (`admitted` is
/// `None`), `unrestored` when its call awaited its restore as it arrived, is
/// judged first ([`judge`]), as is an INVITE admitted before the call now
/// resident on its identity was restored; any other INVITE, and a merged one,
/// runs [`initial_invite_turn`].
pub(super) async fn arrived(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    event: &CallEvent,
    unrestored: bool,
    now_ms: i64,
    admitted: Option<(UnbornCall, SetupBudget)>,
    turn: &mut TurnScope,
) -> Turn {
    let call_ref = guard.call_ref();
    let CallEvent::Sip { message, src, datagram, home, caller, .. } = event else {
        return Turn::Consumed;
    };
    let SipMessage::Request(req) = message.as_ref() else { return Turn::Consumed };
    if admitted.is_none() || ctx.state.contains(call_ref) {
        match judge(ctx, call_ref, (req, (*home, Sender::of_event(event))), unrestored, event, turn)
            .await
        {
            Judged::Left => return Turn::Consumed,
            Judged::Gone => return Turn::Shed,
            Judged::Merged => {}
        }
    }
    let from = (*src, *home, Sender::of_event(event));
    let arrived = (datagram, caller.as_deref());
    initial_invite_turn(ctx, guard, req, from, arrived, now_ms, admitted, turn).await
}

/// The initial-INVITE turn: the admission ladder's router rungs admitted it
/// at ingress (`super::admit`, ADR-0037); here the home judged, the
/// store-fault probe, the identity guard, then build + rule the new call. An
/// INVITE that queued before the call on its identity was resident and falls
/// on it from another home or another authenticated peer is refused bare as the
/// gate refuses it ([`super::wrong_home::falls_on_a_call_of_others`]). The probe
/// runs before the guard's store read, which a faulted store cannot answer: it
/// refuses the INVITE 500, its first response, and no call is born (ADR-0023).
/// A setup its caller CANCELed before this turn ran is born and ruled by no
/// one: no decision, no limiter admit. A setup whose turn starts past its start
/// bound, or whose budget ran out before this turn ran, is refused as an
/// unavailable decision, its call born only to write its record; so is an
/// INVITE refused on sight ([`crate::initial_invite::OnSight`]), which no
/// decision is asked for and which is no admitted call. Only a consulted call
/// sends its caller a 100 (ADR-0070): behind its creation write, or at the
/// fallback bound armed as its decision request leaves; one whose 100 panics
/// as this turn sends it goes no further, the reaper's verdict on the panic
/// ending it. The probe's 500, the identity guard's 500, the cancelled setup,
/// the cordon's, the start bound's or the budget's 503, the refusal on sight,
/// or the accept counts the INVITE's outcome once ([`crate::new_calls`]); a
/// copy is answered 482 and refused as a copy, one retransmitting the INVITE
/// of a call here having been left to that call before this turn
/// (`super::unrestored`). `admitted` is the hold and the setup budget of a new
/// call, `None` for a copy, whose budget only ends its wait for its permits: it
/// asks nothing and answers at once. Every identifier the turn mints is drawn
/// from `turn`; `datagram` is the INVITE as it arrived on the home at place
/// `home`, where the caller's leg lives (ADR-0080), from `sender`, whom that leg
/// is with and of whom `caller` is what the decision is told, `datagram` being what a
/// trace activation backfills its `sip.in` from. The turn closes at the clock's
/// reading after its consult, so a lifecycle handler's deadline runs from the
/// attempt the consult opened.
#[allow(clippy::too_many_arguments)]
async fn initial_invite_turn(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    req: &sip_message::SipRequest,
    (src, home, sender): (SocketAddr, u8, Sender<'_>),
    (datagram, caller): (&sip_message::Bytes, Option<&call::AuthenticatedPeer>),
    now_ms: i64,
    admitted: Option<(UnbornCall, SetupBudget)>,
    turn: &mut TurnScope,
) -> Turn {
    let call_ref = guard.call_ref();
    // ADR-0023
    let class = class_of(req);
    let cseq = req.cseq().seq();
    // A turn with no admission hold is a copy, offered unjudged: never a new
    // call (`super::admit`).
    let copy = admitted.is_none();
    let (unborn, budget) = admitted.unzip();
    let budget = budget.unwrap_or(SetupBudget::NONE);
    if let Some(waited) = budget.elapsed() {
        ctx.metrics.observe_new_call_turn_wait(waited);
    }
    if super::wrong_home::falls_on_a_call_of_others(ctx, call_ref, req, (home, sender)) {
        refuse_identity_in_use(ctx, None, req, (src, home), &mut turn.ids).await;
        return Turn::Consumed;
    }
    if ctx.store_faults.check(StoreFaultPoint::LiveInitialInvite).is_err() {
        let resp = build_unborn_500(&mut turn.ids, req, &ctx.config.minted_final_advertisement);
        if let Ok(mut resp) = resp {
            ctx.rewrite_resident_answer(call_ref, req, src, &mut resp);
            answer(ctx, resp, req, (src, home)).await;
        }
        ctx.metrics.bump_store_fault_rejected();
        if copy {
            ctx.metrics.new_calls().refuse_copy();
        } else {
            ctx.metrics.new_calls().reject(Refusal::StoreFault, class);
        }
        // A call resident on the identity (this INVITE a copy of it, or a new
        // request on it) owns the queue and keeps it.
        if !ctx.state.contains(call_ref) {
            return Turn::Shed;
        }
        if !copy {
            ctx.state.clear_setup_cancelled(call_ref, cseq);
        }
        return Turn::Consumed;
    }

    // A copy is a request merged with the INVITE it copies (RFC 3261
    // §8.2.2.2): answered 482, it creates no call, as no call is born past
    // the admission ladder.
    let resident = ctx.state.contains(call_ref);
    if copy {
        refuse_merged(ctx, call_ref, req, (src, home), &mut turn.ids).await;
        return if resident { Turn::Consumed } else { Turn::Shed };
    }
    // A new request on the identity of a call still here: one call per
    // identity, so the caller is told to retry once it is gone (§14.2).
    if resident {
        refuse_identity_in_use(ctx, Some(call_ref), req, (src, home), &mut turn.ids).await;
        ctx.state.clear_setup_cancelled(call_ref, cseq);
        return Turn::Consumed;
    }

    let wrote_from = caller.map_or(src, |caller| caller.from);
    let named = (call_ref.to_string(), sender.peer_of_a_leg(wrote_from));
    let mut call =
        build_initial_call_as(req, src, (&ctx.config, home), named, &mut turn.ids, now_ms);
    call.a_leg.zone = sender.zone_of_a_leg();
    call.caller_peer = caller.cloned().map(Box::new);
    call.received_at = budget.received_ms(&ctx.clock).map_or(now_ms, |at| at.min(now_ms));
    crate::generation_source::pin_at_creation(ctx.generations.as_ref(), &mut call);
    let (config, missing) = match ctx.config_of(&call) {
        Ok(config) => (config, false),
        Err(Missing) => (TurnConfig::Node(&ctx.config), true),
    };
    // A call is born only with a record that rebuilds its caller's INVITE
    // (ADR-0052 §11): an INVITE whose record does not is refused from the
    // INVITE itself.
    let Ok(caller) = crate::rules::relay::rebuild_a_leg_invite(&call.a_leg_invite) else {
        let resp = build_unborn_500(&mut turn.ids, req, &ctx.config.minted_final_advertisement);
        if let Ok(resp) = resp {
            answer(ctx, resp, req, (src, home)).await;
        }
        ctx.metrics.new_calls().reject(Refusal::Unrecoverable, class);
        ctx.state.clear_setup_cancelled(call_ref, cseq);
        return Turn::Shed;
    };

    // The caller CANCELed while this turn waited (marked at ingress): the
    // transaction layer already answered 487. The call is born so the queued
    // `Cancelled` turn ends it with its Cancel CDR; it is neither accepted nor
    // treated (`adm`). A cordoned node refuses the call before its decision;
    // the call is born only to write its record (ADR-0050 §9). So does a turn
    // whose setup budget ran out before it ran (ADR-0022 X1).
    let cancelled = ctx.state.is_setup_cancelled(call_ref, cseq);
    let missing = !cancelled && missing;
    let cordoned = !cancelled && !missing && ctx.readiness.state() == ReadinessState::Cordoned;
    let closed = !cancelled && !missing && !cordoned && ctx.readiness.refuses_new_calls();
    let cordoned_or_closed = cordoned || closed;
    let late = !cancelled && !missing && !cordoned_or_closed && budget.started_late();
    let spent = !cancelled && !missing && !cordoned_or_closed && !late && budget.spent();
    let on_sight = if cancelled || missing || cordoned_or_closed || late || spent {
        None
    } else {
        crate::initial_invite::OnSight::of(&call, &caller)
    };
    let consults =
        !(cancelled || missing || cordoned_or_closed || late || spent) && on_sight.is_none();
    if cancelled {
        ctx.metrics.new_calls().cancel(class);
    } else if missing {
        ctx.metrics.new_calls().reject(Refusal::GenerationMissing, class);
        ctx.metrics.bump_config_generation_missing();
    } else if cordoned {
        ctx.metrics.new_calls().reject(Refusal::Cordoned, class);
    } else if closed {
        ctx.metrics.new_calls().reject(Refusal::Draining, class);
    } else if late {
        ctx.metrics.new_calls().reject(Refusal::StartBound, class);
    } else if spent {
        ctx.metrics.new_calls().reject(Refusal::SetupBudget, class);
    } else if let Some(why) = &on_sight {
        ctx.metrics.new_calls().reject(Refusal::OnSight, class);
        if let crate::initial_invite::OnSight::DescriptionTooLarge(past) = why {
            ctx.metrics.record_description_past_bound(*past);
        }
    } else {
        ctx.metrics.new_calls().accept(class);
        // The `adm` published on X-Overload counts non-emergency calls only:
        // the LB's AIMD caps non-emergency traffic alone.
        if class != Class::Emergency {
            ctx.overload.increment_non_emergency_admitted();
        }
    }

    if let Some(ring) = crate::message_ring::Ring::of(&ctx.config) {
        let a_leg = call.a_leg.leg_id.clone();
        call = ring.invite_received(call, &a_leg, req, now_ms);
    }
    // The call is placed on the worker pair the proxy's cookie names; the
    // backlog toward that backup may leave the call with none, for life
    // (ADR-0055 §3).
    let topology = topology_from_cookie(req, &ctx.config.self_ordinal, call_ref);
    let topology = match topology {
        Some(placed) if !placed.bak.is_empty() => Some(placed),
        unbacked => ctx.turn_probe.unplaced(&ctx.config.self_ordinal).or(unbacked),
    };
    let owners = crate::store::envelope::owners(&ctx.relay_owner, topology.as_ref());
    if super::commit::fenced(ctx, call_ref) {
        return Turn::Consumed;
    }
    if consults {
        crate::anchor::owe_from_birth(ctx, &mut call);
    }
    let backed = ctx.state.admit_backup(call_ref, topology.as_ref());
    ctx.state.create(call.clone(), topology);
    if backed {
        ctx.state.flush(guard, &call);
    }
    if consults && !trying_behind_the_creation_write(ctx, call_ref, req).await {
        return Turn::Consumed;
    }
    // Born: the call counts as live from here.
    drop(unborn);
    // The consult reads the setup-CANCEL mark itself, after its last await;
    // the other arms await nothing and leave it to the drop guard below.
    let (mut consulted, mut recorded) = (false, false);
    let advertisement = &ctx.config.minted_final_advertisement;
    let mut handled = if cancelled {
        cancelled_setup(call.clone(), &caller, datagram, now_ms)
    } else if missing {
        super::generation_missing::refused(ctx, call.clone(), &caller, now_ms)
    } else if cordoned_or_closed || late || spent {
        refused_unavailable(ctx, call.clone(), &caller, now_ms)
    } else if let Some(why) = on_sight {
        why.refuse(call.clone(), &caller, advertisement, now_ms)
    } else {
        consulted = true;
        // `datagram` is the only place the INVITE as it arrived exists (the
        // call carries a header snapshot, not bytes).
        let setup_cancelled = || ctx.state.is_setup_cancelled(call_ref, cseq);
        let consult = handle_initial_invite(
            call.clone(),
            &caller,
            ctx.decision.as_ref(),
            &ctx.limiter,
            #[cfg(feature = "media")]
            crate::anchor::Anchoring::at_birth(ctx),
            &config,
            &owners,
            turn,
            &ctx.services,
            datagram,
            &ctx.clock,
            now_ms,
            budget,
            &setup_cancelled,
        );
        arm_the_fallback_100(ctx, req).await;
        let consult = consult_writing_its_cancel(ctx, guard, &call, &caller, consult).await;
        match consult {
            Consulted::Applied(result) => *result,
            // The caller CANCELed during the round trip: the txn layer already
            // finalized the a-leg INVITE (200 + 487, the transaction's ONE
            // final, RFC 3261 §17.2.1) and the `Cancelled` event is queued
            // right behind this turn. The decision is recorded, never applied:
            // no b-leg launch, no authored final; the queued `handle-cancel`
            // turn owns the termination (its Cancel CDR keeps the ADR-0022 X2
            // synthesis silent).
            Consulted::Cancelled(decided) => {
                recorded = true;
                ctx.metrics.bump_decision_dropped_cancelled();
                tracing::debug!(
                    %call_ref,
                    "decision recorded, not applied: caller CANCELed during the decision round trip"
                );
                HandlerResult {
                    call: recorded_turn(&call, *decided),
                    effects: HandlerEffects::new(),
                }
            }
        }
    };
    // ── Drop guard ────────────────────────────────────────────────────
    // The caller CANCELed while an arm that consults nothing ran (the
    // malformed-INVITE 400, the cordon's 503): its result is moot, dropped
    // whole. The mark write (ingress run loop) and the reads here and in the
    // consult are not ordered by the per-call lock, so a marking that lands
    // after them reverts to the pre-drop path for that scheduler sliver — the
    // b-leg is launched then CANCELed (§9.1-held until a provisional),
    // indistinguishable from the unavoidable wire race.
    if !cancelled && !consulted && ctx.state.is_setup_cancelled(call_ref, cseq) {
        handled = dropped_on_setup_cancel(&call, handled);
    } else if !cancelled && !recorded && ctx.readiness.left_the_slice() {
        // This node's endpoint left the slice while the decision was in
        // flight, so the decision is not applied: the callee is never dialled
        // for a call its backups took over (ADR-0047). The caller is refused
        // here whether or not a backup answered it too.
        handled = refused_after_leaving_the_slice(ctx, &call, &caller, handled, now_ms);
    }
    let enforced = crate::rules::invariants::enforce(
        &ctx.obligations,
        &call,
        crate::rules::invariants::finalize(handled),
        now_ms,
        crate::rules::invariants::UnansweredCaller::Answer(&ctx.config.minted_final_advertisement),
        &mut turn.notes,
    );
    let closed_ms = ctx.clock.now_ms();
    let mut exec = ActionExecutor { config: &config, owners: &owners, turn, now_ms: closed_ms };
    let closed = close_turn(&ctx.rules, &TurnStart::unborn(), enforced, &mut exec);
    match crate::caps::hold(&ctx.config.caps, &Gauge::of(&call), Checked::All, turn, closed) {
        Ok(result) => Turn::Result(Box::new(result)),
        Err(tripped) => Turn::Tripped(tripped),
    }
}

/// Refuse `req`, a copy of the INVITE of `call_ref`, 482.
async fn refuse_merged(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &sip_message::SipRequest,
    (src, home): (SocketAddr, u8),
    ids: &mut sip_ids::TurnIds,
) {
    let merged = build_merged_482(ids, req, &ctx.config.minted_final_advertisement);
    if let Ok(mut merged) = merged {
        ctx.rewrite_resident_answer(call_ref, req, src, &mut merged);
        answer(ctx, merged, req, (src, home)).await;
    }
    ctx.metrics.new_calls().refuse_copy();
}

/// Queue the caller's 100 for her INVITE `invite` behind the creation write of
/// `call_ref`, through the call's outbox, so the backup holds the call from
/// before the caller stops retransmitting, not from its decision (ADR-0047,
/// ADR-0055 §3). Only a call that consults queues it: no 100 leaves before
/// the consult (ADR-0070), where the fallback bound is armed too
/// ([`arm_the_fallback_100`]). `false` when it was sent here and panicked.
async fn trying_behind_the_creation_write(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    invite: &SipRequest,
) -> bool {
    behind_the_write(ctx, call_ref, Rider::Trying(Box::new(invite.clone()))).await
}

/// Arm the fallback 100 of the caller's INVITE `invite` (ADR-0070 §2), in the
/// poll that sends the consult's decision request: the transaction layer sends
/// it 200 ms from here unless the rider behind the creation write released it
/// first. The command is queued, never awaiting the layer's turn.
async fn arm_the_fallback_100(ctx: &RouterCtx, invite: &SipRequest) {
    let _ = ctx.txn.arm_trying(invite).await;
}

/// Sends `resp` to where `req` came from, on the home at place `home`. One that does
/// not leave is the caller's to ask again for.
async fn answer(
    ctx: &RouterCtx,
    resp: sip_message::SipResponse,
    req: &sip_message::SipRequest,
    (src, home): (SocketAddr, u8),
) {
    let to = reply_to(&ctx.txn, req, (src, home));
    let _ = ctx.txn.send_response_on(resp, to, HomeId::new(home)).await;
}

/// Refuse `req`, a new INVITE on the identity of the live call `call_ref`,
/// from `src` on the home at place `home`: one call per identity, so it is
/// answered the bare 500 under a To-tag drawn from `ids`, with no
/// `Retry-After`, and counted. The answer passes the
/// embedder's rewrite point on the live call where `rewritten_on` names it,
/// and goes out bare where it names none. It answers and counts and touches
/// nothing of the live call: an initial INVITE's own turn clears the
/// setup-CANCEL mark under that INVITE's CSeq itself.
pub(super) async fn refuse_identity_in_use(
    ctx: &RouterCtx,
    rewritten_on: Option<&str>,
    req: &SipRequest,
    (src, home): (SocketAddr, u8),
    ids: &mut sip_ids::TurnIds,
) {
    let advertised = &ctx.config.minted_final_advertisement;
    if let Ok(mut resp) = build_unborn_500(ids, req, advertised) {
        if let Some(call_ref) = rewritten_on {
            ctx.rewrite_resident_answer(call_ref, req, src, &mut resp);
        }
        answer(ctx, resp, req, (src, home)).await;
    }
    ctx.metrics.new_calls().reject(Refusal::IdentityInUse, class_of(req));
}

/// [`refused_unavailable`] from the pre-handler call ([`discarded_turn`]), so
/// the termination releases what the route admitted.
pub(super) fn refused_after_leaving_the_slice(
    ctx: &RouterCtx,
    pre: &Call,
    caller: &SipRequest,
    handled: HandlerResult,
    now_ms: i64,
) -> HandlerResult {
    refused_unavailable(ctx, discarded_turn(pre, handled.call), caller, now_ms)
}

/// `call`, whose caller's INVITE is `caller`, refused 503 with no
/// Retry-After, as for an unavailable decision (ADR-0022 X3): the record of a
/// call no decision reached.
pub(super) fn refused_unavailable(
    ctx: &RouterCtx,
    call: Call,
    caller: &SipRequest,
    now_ms: i64,
) -> HandlerResult {
    crate::initial_invite::reject_call(
        call,
        caller,
        503,
        Some("Service Unavailable".into()),
        None,
        &[],
        &ctx.config.minted_final_advertisement,
        now_ms,
        TerminationCause::Admission,
    )
}

/// The drop-guard result: the pre-handler call — no b-leg, no wire effects.
fn dropped_on_setup_cancel(pre: &Call, handled: HandlerResult) -> HandlerResult {
    HandlerResult { call: discarded_turn(pre, handled.call), effects: HandlerEffects::new() }
}

/// The pre-handler call carrying the decision `decided` holds, recorded and
/// not applied: its decision log, its callback context and the call ext the
/// decision seeded, beside what [`discarded_turn`] keeps, the call marked
/// [`Call::setup_cancelled`]. No b-leg, no service cursor: no service ran its
/// `init` on it.
pub(super) fn recorded_turn(pre: &Call, decided: Call) -> Call {
    let decision_log = decided.decision_log.clone();
    let decision_ordinal = decided.decision_ordinal;
    let callback_context = decided.callback_context.clone();
    let ext = decided.ext.clone();
    let mut call = discarded_turn(pre, decided);
    call.decision_log = decision_log;
    call.decision_ordinal = decision_ordinal;
    call.callback_context = callback_context;
    call.ext = ext;
    call.setup_cancelled = true;
    call
}

/// The pre-handler call carrying ONLY what a discarded turn already committed
/// *outside* the call. The limiter state `apply_route` admitted rides over so
/// the termination's standard obligation discharge still releases it (the
/// admit↔release pairing survives the drop), and so does the anchor slot the
/// turn ended with, owing the relay session or not
/// ([`crate::anchor::carry_anchor`]). The trace stamp rides over so a sampled
/// call's later turns (the CANCEL, the 487, the termination that closes its
/// registry entry) still emit into its trace.
pub(super) fn discarded_turn(pre: &Call, turn: Call) -> Call {
    let mut call = pre.clone();
    crate::anchor::carry_anchor(&turn, &mut call);
    call.limiter = turn.limiter;
    call.trace_id = turn.trace_id;
    call.root_span_id = turn.root_span_id;
    call.sampled = turn.sampled;
    call
}
