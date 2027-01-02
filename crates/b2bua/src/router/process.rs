//! The per-call handler body: runs on the per-call FIFO with the state lock
//! held — reaper verdict gate, the gates of a relay session told silent
//! (`session_silent_gate`) and of one gone (`session_gone_gate`), the initial-INVITE turn, the incarnation gate,
//! the one-owner gate ([`super::one_owner`]: a routed message takes another
//! live worker's call nowhere), the in-dialog lookup (resident, or
//! materialised as a takeover / on-demand
//! reclaim), the copy of a request the record holds answered
//! ([`super::materialise::answer_copy`]), the re-offer of an unmatched datagram to the transactions the
//! call seeded, the CANCEL the layer matched nothing for, then the rule chain
//! ([`super::rule_chain`]).

use std::sync::Arc;

use call::{Call, CallModelState, TimerType};
use sip_message::SipMessage;

use super::admit::UnbornCall;
use super::commit::{behind_the_write, Rider};
#[cfg(feature = "media")]
use super::dialog_gate::Unusable;
use super::incarnation_gate::of_another_incarnation;

use super::materialise::{
    answer_copy, materialise, materialise_after, reoffer_trigger, Materialised, Offered, Origin,
    Reason, Trigger,
};
use super::peer_metrics::{probe_timed_out, record_keepalive_failure_peer};
use super::pinned::{Missing, TurnConfig};
use super::reclaim::discharge_as_own;
use super::refused_request::{self, Refused};
use super::release::release_orphan;
#[cfg(feature = "media")]
use super::renewed_turn::{renewed, run_rules, Owing};
use super::resolve::Resolution;
use super::runaway::{commit_counted, count_dropped};
#[cfg(feature = "media")]
use super::session_gone_gate::gate as session_gone_gate;
#[cfg(feature = "media")]
use super::session_silent_gate::gate as session_silent_gate;
use super::stray_cancel::reject_stray_cancel;
use super::unrecoverable::discharge_after_turn;
use super::unrestored::left_for_the_restore;
use super::unroutable::answer_no_call;
use super::RouterCtx;
use crate::caps::Tripped;
use crate::effects::HandlerResult;
use crate::limiter::refresh_batch::RefreshAnswered;
use crate::rule_chain::{fired, TurnInput};
use crate::setup_budget::SetupBudget;
use crate::store::TurnGuard;
use crate::turn_scope::TurnScope;
use b2bua_sdk::event::CallEvent;

/// The tag this side holds on `leg_id` of `call`.
fn own_tag_of(call: &Call, leg_id: &str) -> Option<String> {
    let leg = call::helpers::find_leg(call, leg_id)?;
    call::helpers::leg_own_tag(leg).map(str::to_string)
}

/// Trace on a sampled `call` the datagram `event` brought, as the socket
/// received it (ADR-0026): what the parser normalizes stays visible. Traced
/// before any answer to it, so a takeover's trace holds what triggered it.
fn trace_arrival(call: &Call, event: &CallEvent, now_ms: i64) {
    if let CallEvent::Sip { src, datagram, .. } = event {
        if crate::trace::sampled(call) {
            crate::trace::emit::sip_in(call, now_ms, *src, datagram);
        }
    }
}

/// The per-call handler body: check the call out, run the handler, commit.
/// `matched_client_txn`: a response `event` carries answered a client
/// transaction the transaction layer holds. `admitted` is a new call admitted
/// at ingress: its hold, until its call is created (every other exit drops
/// it), and its setup budget. `true` when a turn's outbox entry took the event,
/// and with it what the transaction layer holds for that entry's release; a
/// turn discarded past a per-call cap took nothing.
pub(super) async fn process(
    ctx: &Arc<RouterCtx>,
    event: &CallEvent,
    matched_client_txn: bool,
    res: &mut Resolution,
    admitted: Option<(UnbornCall, SetupBudget)>,
) -> bool {
    let Some(call_ref) = res.call_ref.clone() else {
        // The dispatcher keys every event it runs by its callRef.
        tracing::error!(node = observe::node(), "a dispatched event carries no callRef: dropped");
        return false;
    };
    let guard = ctx.state.lock(&call_ref).await;
    super::reclaim::meet_ahead(ctx, &guard).await;
    let now_ms = ctx.clock.now_ms();
    // The turn opens before its gates: their refusals draw identifiers too.
    let mut turn = TurnScope::of(ctx.id_gen.turn()).with_faults(ctx.wire_faults.snapshot());

    let gate = match reaper_verdict_gate(ctx, event, &guard, now_ms).await {
        Gate::Pass => session_silent_gate(ctx, event, &call_ref).await,
        decided => decided,
    };
    let gate = match gate {
        Gate::Pass => session_gone_gate(ctx, event, &call_ref),
        decided => decided,
    };
    match gate {
        Gate::Consumed => return false,
        Gate::Shed => return release_no_call(ctx, &call_ref, guard).await,
        Gate::Pass => {}
    }

    let mut probe_failed = false;
    let mut passed = None;
    #[cfg_attr(not(feature = "media"), expect(unused_mut, reason = "no turn owes a renewal"))]
    let mut handled = if res.initial_invite {
        let unrestored = res.unrestored_copy;
        let initial = super::initial_turn::arrived(
            ctx, &guard, event, unrestored, now_ms, admitted, &mut turn,
        );
        match initial.await {
            super::initial_turn::Turn::Consumed => return false,
            super::initial_turn::Turn::Shed => {
                return release_no_call(ctx, &call_ref, guard).await;
            }
            super::initial_turn::Turn::Result(r) => Handled::Ran(Ok(*r)),
            super::initial_turn::Turn::Tripped(tripped) => Handled::Ran(Err(tripped)),
        }
    } else if crate::off_turn::is_answer(event) && !ctx.state.contains(&call_ref) {
        // The answer to a request this node sent while it held the call: a
        // call no longer here — a copy stood down or shed, an ended call —
        // takes it nowhere, and it never takes one over: the node serving the
        // call sends its own (ADR-0039). The key its admit may have counted is
        // released only when no node holds the call.
        if !holds_a_record(ctx, &call_ref).await {
            super::callouts::release_admit_fold_call(&ctx.limiter, event);
        }
        return release_no_call(ctx, &call_ref, guard).await;
    } else if let Some(answer) = RefreshAnswered::of(event) {
        // A refresh answer applies to the resident call and never
        // materialises one: an ended call (or one that left this worker)
        // takes no answer, and the dispatch's per-call ephemera go.
        let Some(call) = ctx.state.peek(&call_ref) else {
            ctx.metrics.limiter().count_refresh_discarded(crate::metrics::RefreshDiscard::CallGone);
            return release_no_call(ctx, &call_ref, guard).await;
        };
        let applied =
            super::refresh::answered(ctx, &guard, call, event, &answer, now_ms, &mut turn);
        let Some((result, past)) = Box::pin(applied).await else { return false };
        passed = past;
        Handled::Ran(Ok(result))
    } else {
        if of_another_incarnation(ctx, event, res, |stamp| {
            ctx.state.is_incarnation(&call_ref, stamp) == Some(false)
        }) {
            answer_no_call(ctx, (event, matched_client_txn), &mut turn.ids).await;
            return false;
        }
        if super::store_fault_gate::in_dialog_store_fault_gate(ctx, event, &call_ref, now_ms).await
        {
            return false;
        }
        let owner = super::one_owner::owner_of(ctx, &call_ref, event);
        if owner != super::one_owner::Owner::Here {
            if let super::one_owner::Owner::Primary(primary) = &owner {
                super::one_owner::leave(ctx, event, primary).await;
            }
            return release_no_call(ctx, &call_ref, guard).await;
        }
        let Some(mut call) = resident_or_materialised(ctx, &guard, Trigger::of(event)).await else {
            if !left_for_the_restore(ctx, &call_ref, event).await {
                answer_no_call(ctx, (event, matched_client_txn), &mut turn.ids).await;
            }
            // An admit report for a vanished call (a route fold, a service's
            // admit result): no call is left to own the set its admit may
            // have counted.
            super::callouts::release_admit_fold_call(&ctx.limiter, event);
            return release_no_call(ctx, &call_ref, guard).await;
        };
        res.bind_indexed_leg(&call, event);
        // A copy this event materialised is checked as a resident one was.
        if of_another_incarnation(ctx, event, res, |stamp| call.incarnation() != stamp) {
            answer_no_call(ctx, (event, matched_client_txn), &mut turn.ids).await;
            return false;
        }
        if !super::dialled_peer::is_heard(ctx, &mut call, (event, matched_client_txn), res).await {
            return false;
        }
        // A timer fire reaches the call only while its ledger holds the fired
        // instance, which leaves the ledger as it is delivered.
        let screened =
            crate::rule_chain::timer_screen::screen(&mut call, event, now_ms, &mut turn.notes);
        super::notes::drain(ctx, &call_ref, &mut turn);
        if screened.is_err() {
            return false;
        }
        trace_arrival(&call, event, now_ms);
        if Box::pin(answer_copy(ctx, &call, event)).await {
            return false;
        }
        // The message is resolved to the dialog it names, or refused, before
        // any of the machinery below reads it (RFC 3261 §12.2.2, ADR-0041).
        let resolved = match super::dialog_gate::admit(ctx, &call, event, res, &mut turn.ids) {
            super::dialog_gate::Gate::Pass(resolved) => resolved,
            super::dialog_gate::Gate::Answered { answer, in_order } => {
                let leg = res.source_leg_id.as_str();
                if let Some(r) = &in_order {
                    super::dialog_gate::note_in_order(&mut call, leg, r, event);
                }
                let in_order = in_order.is_some();
                let refused = Refused { event, leg_id: leg, answer, in_order };
                Box::pin(refused_request::land(ctx, &guard, call, refused, now_ms, &mut turn))
                    .await;
                return false;
            }
            super::dialog_gate::Gate::EndsCall(past) => {
                let arrived = (event, res.source_leg_id.as_str());
                let end = super::tripped::end_unread(ctx, &guard, arrived, past, now_ms, &mut turn);
                Box::pin(end).await;
                return false;
            }
            super::dialog_gate::Gate::Dropped => {
                super::unheld::answer_unheld_final(ctx, event, matched_client_txn, &mut turn.ids)
                    .await;
                Box::pin(count_dropped(ctx, &guard, call, event, now_ms, &mut turn)).await;
                return false;
            }
            super::dialog_gate::Gate::Absorbed => {
                Box::pin(count_dropped(ctx, &guard, call, event, now_ms, &mut turn)).await;
                return false;
            }
        };
        super::dialog_gate::note_in_order(&mut call, &res.source_leg_id, &resolved, event);
        probe_failed = probe_timed_out(event, &call, &res.source_leg_id);
        // The layer emitted this datagram with no transaction to match it; a
        // materialisation — this turn's or an earlier one's, whose seeds went in
        // after the datagram was emitted — may hold one now. Re-offered, a match
        // is the layer's to answer and re-emit; this turn ends.
        let call = match reoffer_trigger(ctx, call, event, matched_client_txn).await {
            Offered::Absorbed => return false,
            Offered::Turn(_) if super::late_trying::is_trying(event) => return false,
            Offered::Turn(call) => *call,
        };
        // A CANCEL reaches the router only when the transaction layer matched
        // no INVITE for it; the re-offer above was the seeded INVITE's chance.
        // Otherwise RFC 3261 §9.2: 481, and no effect on the call. The rules
        // never see a CANCEL request.
        let leg_id = res.source_leg_id.as_str();
        let own_tag = own_tag_of(&call, leg_id);
        let stray = reject_stray_cancel(ctx, &call, leg_id, own_tag.as_deref(), event);
        if let Some(answer) = stray.map(Box::new) {
            let refused = Refused { event, leg_id, answer: Some(answer), in_order: false };
            Box::pin(refused_request::land(ctx, &guard, call, refused, now_ms, &mut turn)).await;
            return false;
        }
        match ctx.config_of(&call) {
            Err(Missing) if call.state == CallModelState::Active => NotRun::missing(call),
            _ if fired(event, &TimerType::LimiterRefresh) => {
                let (result, past) = super::refresh::due(ctx, call, event, now_ms, &mut turn);
                passed = past;
                Handled::Ran(Ok(result))
            }
            config => {
                let config = config.unwrap_or(TurnConfig::Node(&ctx.config));
                let input = TurnInput {
                    event,
                    call_ref: &call_ref,
                    source_leg_id: &res.source_leg_id,
                    direction: res.direction,
                    resolved,
                    matched_client_txn,
                    now_ms,
                    owners: ctx.owners(&call_ref),
                };
                run_rules(ctx, &config, call, input, &mut turn)
            }
        }
    };
    #[cfg(feature = "media")]
    if let Handled::Not(NotRun::Unrenewed(Some(owing))) = handled {
        let taken = (event, &*res, matched_client_txn);
        handled = Box::pin(renewed(ctx, *owing, taken, now_ms, &mut turn)).await;
    }
    if super::commit::fenced(ctx, &call_ref) {
        return true;
    }
    if turn.notes.unrecoverable() {
        let ran = matches!(handled, Handled::Ran(Ok(_)));
        let arrived = (event, matched_client_txn);
        return end_unrecoverable(ctx, &call_ref, guard, ran, arrived, now_ms, &mut turn).await;
    }
    let result = match handled {
        Handled::Ran(Ok(result)) => result,
        Handled::Ran(Err(tripped)) => {
            super::notes::drain_discarded(ctx, &mut turn);
            let safepoint = ctx.state.peek(&call_ref);
            let in_hand = (!res.initial_invite).then_some(event);
            super::tripped::fail_turn(ctx, &guard, in_hand, tripped, safepoint, now_ms).await;
            return false;
        }
        Handled::Not(why) => {
            Box::pin(end_unrun(ctx, &guard, why, (event, res), now_ms, &mut turn)).await;
            return false;
        }
    };

    if probe_failed {
        record_keepalive_failure_peer(ctx, &res.source_leg_id, &result.call);
    }

    let label = super::turn_label::EventSummary { call_ref: &call_ref, event };
    let counted = (result, passed);
    commit_counted(ctx, &guard, counted, now_ms, &label, Some(event), &mut turn).await
}

/// End `call_ref`, whose turn on `arrived` read its record unable to serve it
/// ([`discharge_after_turn`]), the turn's notes kept when its handler `ran`.
/// `false`: the turn took nothing ([`process`]).
async fn end_unrecoverable(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    guard: TurnGuard,
    ran: bool,
    arrived: (&CallEvent, bool),
    now_ms: i64,
    turn: &mut TurnScope,
) -> bool {
    if ran {
        super::notes::drain(ctx, call_ref, turn);
    } else {
        super::notes::drain_discarded(ctx, turn);
    }
    if discharge_after_turn(ctx, &guard, arrived, now_ms, &mut turn.ids).await {
        return false;
    }
    release_no_call(ctx, call_ref, guard).await
}

/// What a turn's handler came to.
#[expect(clippy::large_enum_variant, reason = "Ran is every turn's; boxing it allocates per turn")]
pub(super) enum Handled {
    /// The handler ran: its result, or the cap it crossed.
    Ran(Result<HandlerResult, Tripped>),
    /// No turn lands, and the call is to be ended ([`end_unrun`]).
    Not(NotRun),
}

/// Why no turn of a call's lands.
pub(super) enum NotRun {
    /// The live call pins a generation this node does not hold: no handler
    /// runs.
    Missing(Box<Call>),
    /// The turn is discarded, the relay having renewed no key for a party
    /// that moved, or `Some` not having been asked yet: [`renewed`] then runs
    /// it again.
    #[cfg(feature = "media")]
    Unrenewed(Option<Box<Owing>>),
}

impl NotRun {
    /// What became of a turn on `call`, which pins a generation not held.
    fn missing(call: Call) -> Handled {
        Handled::Not(Self::Missing(Box::new(call)))
    }
}

/// End `guard`'s call, whose turn on `event` does not land for `why`.
async fn end_unrun(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    why: NotRun,
    (event, res): (&CallEvent, &Resolution),
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let source_leg_id = res.source_leg_id.as_str();
    match why {
        NotRun::Missing(call) => {
            super::notes::drain(ctx, guard.call_ref(), turn);
            let direction = res.direction;
            let in_hand = super::off_wire::InHand { event, source_leg_id, direction };
            super::generation_missing::end_missing(ctx, guard, *call, in_hand, now_ms).await;
        }
        #[cfg(feature = "media")]
        NotRun::Unrenewed(_) => {
            let (arrived, why) = ((event, source_leg_id), Unusable::KeysNotRenewed);
            super::tripped::end_unread(ctx, guard, arrived, why, now_ms, turn).await;
        }
    }
}

/// Run the rules of `input` on `call`: a worker built without the `media`
/// feature renews no key.
#[cfg(not(feature = "media"))]
fn run_rules(
    ctx: &RouterCtx,
    config: &TurnConfig<'_>,
    call: Call,
    input: TurnInput<'_>,
    turn: &mut TurnScope,
) -> Handled {
    let framework = ctx.framework_under(config);
    Handled::Ran(crate::rule_chain::rule_chain_turn(&framework, call, input, turn))
}

/// How a pre-handler gate resolved the event.
pub(super) enum Gate {
    /// Falls through to the normal handler path.
    Pass,
    /// Fully consumed — return, keeping the per-call ephemera (the call, or a
    /// retransmit whose call exists).
    Consumed,
    /// Consumed AND the dispatch's fresh per-call queue/lock must be torn down
    /// via [`release_orphan`] (no call was ever, or will ever be, resident).
    Shed,
}

/// The call-reaper verdict gate (ADR-0020 X5/X6) — runs BEFORE any
/// materialisation, plus the last-touched liveness stamp. A verdict is
/// check-then-act made safe: it applies only if the call's last-touched stamp
/// still matches what the sweep observed (stale) or the call is still resident
/// (fatal-error/discharge/release, an operator's release ADR-0050 §10). Running before
/// the in-dialog lookup means a late verdict for a RELEASED call can never
/// resurrect it from the replica store via on-demand reclaim.
async fn reaper_verdict_gate(
    ctx: &Arc<RouterCtx>,
    event: &CallEvent,
    guard: &TurnGuard,
    now_ms: i64,
) -> Gate {
    let call_ref = guard.call_ref();
    if let CallEvent::InternalEvent { topic, outcome, payload, .. } = event {
        if topic == crate::reaper::REAPER_TOPIC || topic == crate::release_all::TOPIC {
            let watermark = payload.get("watermark").and_then(|v| v.as_i64());
            let current = ctx.state.last_touched(call_ref);
            if !crate::reaper::verdict_confirmed(outcome, watermark, current) {
                if current.is_none() && !ctx.state.contains(call_ref) {
                    // The call is gone — but this verdict's dispatch may have
                    // spun up a fresh per-call queue. Tear it down via the
                    // orphan path so nothing ratchets.
                    return Gate::Shed;
                }
                return Gate::Consumed;
            }
            if topic == crate::reaper::REAPER_TOPIC && outcome == crate::reaper::OUTCOME_RELEASE {
                Box::pin(super::cut_short::release_from_record(ctx, guard, now_ms)).await;
                return Gate::Consumed;
            }
            if super::cut_short::release_if_ended(ctx, guard).await {
                return Gate::Consumed;
            }
            if crate::reaper::drawn_by_a_panic(payload) {
                Box::pin(super::cut_short::answer_ahead_of_the_verdict(ctx, call_ref)).await;
            }
            if outcome == crate::reaper::OUTCOME_DISCHARGE {
                // Strike-2: the rules path itself failed. Force the last
                // persisted snapshot terminal and run it through the ORDINARY
                // finalize → enforce → commit_turn — the ObligationSet
                // discharges the CDR + limiter holds, RemoveCall logs the
                // delete and rides release_call(Terminated) (X6).
                if !ctx.state.contains(call_ref) {
                    return Gate::Consumed;
                }
                ctx.metrics.bump_reaper_discharged();
                discharge_as_own(ctx, guard, now_ms).await;
                return Gate::Consumed;
            }
            // A confirmed stale / fatal-error verdict falls through to the
            // normal rules (`reaper-stale` / `reaper-fatal-error`). It does
            // NOT refresh the stamp — an ineffective verdict must keep the
            // call stale so the sweep escalates instead of waiting idle_max.
        }
    } else if matches!(event, CallEvent::Sip { .. }) {
        // The last-touched stamp (ADR-0020 X4): liveness derives from **real
        // SIP traffic only** — a received message here, or a turn that sent
        // SIP out (stamped in `commit_turn` after the outbound effects).
        // Self-generated turns that touch no wire (`LimiterRefresh`, internal
        // events, timer fires whose rules emit nothing) deliberately do NOT
        // stamp — the call must not vouch for itself, or a crash-orphaned call
        // refreshing its limiter holds would keep itself reaper-"fresh" while
        // SIP-dead. A wedged FIFO never reaches this line — its stamp freezes,
        // which IS the staleness signal the sweep reads.
        ctx.state.touch(call_ref, now_ms);
    }
    Gate::Pass
}

/// The gate of a relay session gone, which a worker built without the
/// `media` feature never meets: every event passes.
#[cfg(not(feature = "media"))]
fn session_gone_gate(_ctx: &RouterCtx, _event: &CallEvent, _call_ref: &str) -> Gate {
    Gate::Pass
}

/// The gate of a relay session told silent, which a worker built without the
/// `media` feature never meets: every event passes.
#[cfg(not(feature = "media"))]
async fn session_silent_gate(_ctx: &RouterCtx, _event: &CallEvent, _call_ref: &str) -> Gate {
    Gate::Pass
}

/// Whether this node's store holds a body of `call_ref`, as its backup or as
/// its primary: the call lives on, here or elsewhere.
async fn holds_a_record(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.state.peek_replica(call_ref).await.is_ok()
        || ctx.state.peek_reclaimable(call_ref).await.is_ok()
}

/// Release the per-call queue the dispatch opened for `call_ref`, a turn having
/// left no call here: nothing else would, and its creation would stay counted
/// ([`release_orphan`]: no store mutation, so no delete is propagated). The
/// `guard` goes first, so a step deferred behind the turn runs before the
/// release. `false`: the turn took nothing ([`process`]).
async fn release_no_call(ctx: &Arc<RouterCtx>, call_ref: &str, guard: TurnGuard) -> bool {
    drop(guard);
    release_orphan(ctx, call_ref).await;
    false
}

/// The live call for an in-dialog event: resident (a parked one armed), or
/// materialised as an acting-backup takeover (`bak:`), or — for a ref this
/// node is primary for — as an on-demand reclaim (`pri:`), the in-dialog
/// request that races the bulk sweep on a rebooted primary, written as every
/// reclaim is (ADR-0047 D7). `None` = a genuine orphan, or a deferred
/// terminal this call just discharged through the reclaim funnel (CDR written,
/// delete propagated); the request then draws the orphan 481 (ADR-0020 X3),
/// or is left unanswered while this node, its primary, is not ready.
async fn resident_or_materialised(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    trigger: Trigger,
) -> Option<Call> {
    let first = materialise_after(ctx, guard, Origin::Takeover, trigger).await;
    let disposition = match first {
        Materialised::Refused(Reason::NotBackupRole) => {
            let reclaimed = materialise(ctx, guard, Origin::Reclaim).await;
            if let Materialised::Served { call, .. } = &reclaimed {
                super::reclaim::announce_reclaim(ctx, guard, call.clone());
            }
            reclaimed
        }
        other => other,
    };
    match disposition {
        Materialised::Served { call, .. }
        | Materialised::Resident(call)
        | Materialised::Parked(call) => Some(call),
        Materialised::Refused(_) => None,
    }
}

/// Send `answer`, the router's answer to `event`'s request, behind the write
/// that recorded it, from the home the request arrived on.
pub(super) async fn answer_after_the_write(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    event: &CallEvent,
    answer: Option<Box<sip_message::SipResponse>>,
) {
    let (Some(answer), CallEvent::Sip { message, src, home, .. }) = (answer, event) else {
        return;
    };
    let dest = match message.as_ref() {
        SipMessage::Request(req) => super::reply_to::reply_to(&ctx.txn, req, (*src, *home)),
        SipMessage::Response(_) => *src,
    };
    let home = sip_txn::HomeId::new(*home);
    behind_the_write(ctx, call_ref, Rider::Answer(answer, dest, home)).await;
}
