//! The per-call handler body: runs on the per-call FIFO with the state lock
//! held — reaper verdict gate, the gate of a relay session gone
//! (`session_gone_gate`), the initial-INVITE turn, the incarnation gate,
//! the one-owner gate ([`super::one_owner`]: a routed message takes another
//! live worker's call nowhere), the in-dialog lookup (resident, or
//! materialised as a takeover / on-demand
//! reclaim), the re-offer of an unmatched datagram to the transactions the
//! call seeded, the CANCEL the layer matched nothing for, then the rule chain
//! ([`super::rule_chain`]).

use std::sync::Arc;

use call::{Call, CallModelState, TimerType};
use sip_message::{Method, SipMessage};

use super::admit::UnbornCall;
use super::commit::{behind_the_write, commit_turn, Rider};
use super::incarnation_gate::of_another_incarnation;

use super::materialise::{
    materialise, materialise_after, reoffer_trigger, Materialised, Offered, Origin, Reason,
};
use super::peer_metrics::{probe_timed_out, record_keepalive_failure_peer};
use super::pinned::{Missing, TurnConfig};
use super::reclaim::discharge_as_own;
use super::release::{release_call, ReleaseKind};
use super::resolve::Resolution;
#[cfg(feature = "media")]
use super::session_gone_gate::gate as session_gone_gate;
use super::stray_cancel::reject_stray_cancel;
use super::unrecoverable::discharge_after_turn;
use super::unroutable::{answer_no_call, left_for_the_reclaim};
use super::RouterCtx;
use crate::caps::Tripped;
use crate::effects::HandlerResult;
use crate::limiter::refresh_batch::RefreshAnswered;
use crate::rule_chain::{enforced, fired, rule_chain_turn, TurnInput};
use crate::setup_budget::SetupBudget;
use crate::turn_scope::TurnScope;
use b2bua_sdk::event::CallEvent;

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
    mut res: Resolution,
    admitted: Option<(UnbornCall, SetupBudget)>,
) -> bool {
    let Some(call_ref) = res.call_ref.clone() else {
        // The dispatcher keys every event it runs by its callRef.
        tracing::error!(node = observe::node(), "a dispatched event carries no callRef: dropped");
        return false;
    };
    let _guard = ctx.state.lock(&call_ref).await;
    let now_ms = ctx.clock.now_ms();
    // The turn opens before its gates: their refusals draw identifiers too.
    let mut turn = TurnScope::of(ctx.id_gen.turn()).with_faults(ctx.wire_faults.snapshot());

    let gate = match reaper_verdict_gate(ctx, event, &call_ref, now_ms).await {
        Gate::Pass => session_gone_gate(ctx, event, &call_ref),
        decided => decided,
    };
    match gate {
        Gate::Consumed => return false,
        Gate::Shed => {
            drop(_guard);
            release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
            return false;
        }
        Gate::Pass => {}
    }

    let mut probe_failed = false;
    let handled = if res.initial_invite {
        let (req, src, datagram, home) = match event {
            CallEvent::Sip { message, src, datagram, home } => match message.as_ref() {
                SipMessage::Request(r) => (r.clone(), *src, datagram, *home),
                _ => return false,
            },
            _ => return false,
        };
        if res.deferred_copy {
            let arrival = (src, home);
            match super::deferred_copy::judge(ctx, &call_ref, &req, arrival, event, &mut turn).await
            {
                super::deferred_copy::Judged::Parked => {}
                super::deferred_copy::Judged::Absorbed => return false,
                super::deferred_copy::Judged::Gone => {
                    drop(_guard);
                    release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
                    return false;
                }
            }
        }
        let initial = super::initial_turn::initial_invite_turn(
            ctx,
            &call_ref,
            &req,
            (src, home),
            datagram,
            now_ms,
            admitted,
            &mut turn,
        );
        match initial.await {
            super::initial_turn::Turn::Consumed => return false,
            // A final went on the wire with no call here, but this dispatch created a
            // per-call queue (one `bump_creation`) for a brand-new call_ref and
            // nothing will ever emit `RemoveCall`. Release through the one
            // teardown executor (`ReleaseKind::Orphan`: no store mutation, so
            // no spurious reverse-propagated delete) so the worker exits and
            // `removals` balances `creations`.
            super::initial_turn::Turn::Shed => {
                drop(_guard);
                release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
                return false;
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
        drop(_guard);
        release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
        return false;
    } else if let Some(answer) = RefreshAnswered::of(event) {
        // A refresh answer applies to the resident call and never
        // materialises one: an ended call (or one that left this worker)
        // takes no answer, and the dispatch's per-call ephemera go.
        let Some(call) = ctx.state.peek(&call_ref) else {
            ctx.metrics.limiter().count_refresh_discarded(crate::metrics::RefreshDiscard::CallGone);
            drop(_guard);
            release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
            return false;
        };
        let before = call.clone();
        let Some(res) =
            crate::limiter::refresh_turn::apply_answer(&ctx.metrics, call, &answer, now_ms)
        else {
            return false;
        };
        Handled::Ran(Ok(enforced(&ctx.framework(), &before, res, now_ms, &mut turn.notes)))
    } else {
        if of_another_incarnation(ctx, event, &res, |stamp| {
            ctx.state.is_incarnation(&call_ref, stamp) == Some(false)
        }) {
            answer_no_call(ctx, event, &mut turn.ids).await;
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
            drop(_guard);
            release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
            return false;
        }
        let Some(call) = resident_or_materialised(ctx, &call_ref, answered(event)).await else {
            if !left_for_the_reclaim(ctx, &call_ref, event).await {
                answer_no_call(ctx, event, &mut turn.ids).await;
            }
            // An admit report for a vanished call (a route fold, a service's
            // admit result): no call is left to own the set its admit may
            // have counted.
            super::callouts::release_admit_fold_call(&ctx.limiter, event);
            // This event was dispatched into a fresh per-call queue (one
            // `bump_creation`), but resolved to NO live call — nothing will
            // ever emit `RemoveCall`, and a per-call dispatch worker exits ONLY
            // on poison, so the queue, its idle task and the unmatched
            // creation would leak permanently (a mass-orphan failover turns
            // that into an `active_calls` ratchet that never drains). Release
            // through the one teardown executor (`ReleaseKind::Orphan` — no
            // store mutation, so no spurious reverse-propagated delete). The
            // guard goes first, so a step a sweep deferred behind this turn
            // runs before the release.
            drop(_guard);
            release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
            return false;
        };
        res.bind_indexed_leg(&call, event);
        // A copy this event materialised is checked as a resident one was.
        if of_another_incarnation(ctx, event, &res, |stamp| call.incarnation() != stamp) {
            answer_no_call(ctx, event, &mut turn.ids).await;
            return false;
        }
        // A timer fire reaches the call only while its ledger holds the fired
        // instance, which leaves the ledger as it is delivered.
        let mut call = call;
        let screened =
            crate::rule_chain::timer_screen::screen(&mut call, event, now_ms, &mut turn.notes);
        super::notes::drain(ctx, &call_ref, &mut turn);
        if screened.is_err() {
            return false;
        }
        // Traced call: the message as it arrived, raw (ADR-0026), before any
        // answer to it — the re-offer's or the stray-CANCEL 481 — so the
        // datagram that triggered a takeover is in the trace. `datagram` is the
        // received datagram itself, before the transport's Via stamp, so a
        // lenient-parser normalization — a folded header, an odd-cased name, a
        // rewritten URI — stays visible in the very artifact that exists to
        // diagnose it. Guarded, and it borrows: no copy either way.
        if let CallEvent::Sip { src, datagram, .. } = event {
            if crate::trace::sampled(&call) {
                crate::trace::emit::sip_in(&call, now_ms, *src, datagram);
            }
        }
        // The message is resolved to the dialog it names, or refused, before
        // any of the machinery below reads it (RFC 3261 §12.2.2, ADR-0041).
        let resolved = match super::dialog_gate::admit(ctx, &call, event, &res, &mut turn.ids) {
            super::dialog_gate::Gate::Pass(resolved) => resolved,
            super::dialog_gate::Gate::Answered { answer, in_order } => {
                let leg = res.source_leg_id.as_str();
                if let Some(r) = &in_order {
                    super::dialog_gate::note_in_order(&mut call, leg, r, event);
                }
                let taken = in_order.is_some();
                record_refusal(ctx, call, leg, event, answer.as_deref(), taken, now_ms);
                answer_after_the_write(ctx, &call_ref, event, answer).await;
                return false;
            }
            super::dialog_gate::Gate::Dropped => {
                super::unheld::answer_unheld_final(ctx, event, matched_client_txn, &mut turn.ids)
                    .await;
                return false;
            }
            super::dialog_gate::Gate::Absorbed => return false,
        };
        super::dialog_gate::note_in_order(&mut call, &res.source_leg_id, &resolved, event);
        probe_failed = probe_timed_out(event, &call, &res.source_leg_id);
        // The layer emitted this datagram with no transaction to match it; a
        // materialisation — this turn's or an earlier one's, whose seeds went in
        // after the datagram was emitted — may hold one now. Re-offered, a match
        // is the layer's to answer and re-emit; this turn ends.
        let call = match reoffer_trigger(ctx, call, event, matched_client_txn).await {
            Offered::Absorbed => return false,
            Offered::Turn(call) => *call,
        };
        // A CANCEL reaches the router only when the transaction layer matched
        // no INVITE for it; the re-offer above was the seeded INVITE's chance.
        // Otherwise RFC 3261 §9.2: 481, and no effect on the call. The rules
        // never see a CANCEL request.
        let own_tag = call::helpers::find_leg(&call, &res.source_leg_id)
            .and_then(call::helpers::leg_own_tag)
            .map(str::to_string);
        if let Some(answer) =
            reject_stray_cancel(ctx, &call, &res.source_leg_id, own_tag.as_deref(), event)
        {
            record_refusal(ctx, call, &res.source_leg_id, event, Some(&answer), false, now_ms);
            answer_after_the_write(ctx, &call_ref, event, Some(Box::new(answer))).await;
            return false;
        }
        match ctx.config_of(&call) {
            Err(Missing) if call.state == CallModelState::Active => {
                Handled::Missing(Box::new(call))
            }
            // The limiter-refresh timer marks the call due on the worker's refresh
            // batch outside the rule chain; the call never waits on the limiter.
            _ if fired(event, &TimerType::LimiterRefresh) => {
                let before = call.clone();
                let limiter = &ctx.limiter;
                let res =
                    crate::limiter::refresh_turn::on_refresh_due(limiter, call, &call_ref, now_ms);
                Handled::Ran(Ok(enforced(&ctx.framework(), &before, res, now_ms, &mut turn.notes)))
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
                let framework = ctx.framework_under(&config);
                Handled::Ran(rule_chain_turn(&framework, call, input, &mut turn))
            }
        }
    };
    if super::commit::fenced(ctx, &call_ref) {
        return true;
    }
    if turn.notes.unrecoverable() {
        if matches!(handled, Handled::Ran(Ok(_))) {
            super::notes::drain(ctx, &call_ref, &mut turn);
        } else {
            super::notes::drain_discarded(ctx, &mut turn);
        }
        let ids = &mut turn.ids;
        if !discharge_after_turn(ctx, &call_ref, event, now_ms, ids).await {
            drop(_guard);
            release_call(ctx, &call_ref, ReleaseKind::Orphan).await;
        }
        return false;
    }
    let result = match handled {
        Handled::Ran(Ok(result)) => result,
        Handled::Ran(Err(tripped)) => {
            super::notes::drain_discarded(ctx, &mut turn);
            let safepoint = ctx.state.peek(&call_ref);
            let in_hand = (!res.initial_invite).then_some(event);
            super::tripped::fail_turn(ctx, &call_ref, in_hand, tripped, safepoint, now_ms).await;
            return false;
        }
        Handled::Missing(call) => {
            super::notes::drain(ctx, &call_ref, &mut turn);
            let source_leg_id = res.source_leg_id.as_str();
            let in_hand =
                super::off_wire::InHand { event, source_leg_id, direction: res.direction };
            let ending =
                super::generation_missing::end_missing(ctx, &call_ref, *call, in_hand, now_ms);
            Box::pin(ending).await;
            return false;
        }
    };

    if probe_failed {
        record_keepalive_failure_peer(ctx, &res.source_leg_id, &result.call);
    }

    let label = super::turn_label::EventSummary { call_ref: &call_ref, event };
    commit_turn(ctx, &call_ref, result, now_ms, &label, Some(event), Some(&mut turn)).await
}

/// What a turn's handler came to.
#[expect(clippy::large_enum_variant, reason = "Ran is every turn's; boxing it allocates per turn")]
enum Handled {
    /// The handler ran: its result, or the cap it crossed.
    Ran(Result<HandlerResult, Tripped>),
    /// The live call pins a generation this node does not hold: no handler
    /// runs, the call is ended ([`super::generation_missing`]).
    Missing(Box<Call>),
}

/// How a pre-handler gate resolved the event.
pub(super) enum Gate {
    /// Falls through to the normal handler path.
    Pass,
    /// Fully consumed — return, keeping the per-call ephemera (the call, or a
    /// retransmit whose call exists).
    Consumed,
    /// Consumed AND the dispatch's fresh per-call queue/lock must be torn down
    /// via `ReleaseKind::Orphan` (no call was ever, or will ever be, resident).
    Shed,
}

/// The call-reaper verdict gate (ADR-0020 X5/X6) — runs BEFORE any
/// materialisation, plus the last-touched liveness stamp. A verdict is
/// check-then-act made safe: it applies only if the call's last-touched stamp
/// still matches what the sweep observed (stale) or the call is still resident
/// (fatal-error/discharge, an operator's release ADR-0050 §10). Running before
/// the in-dialog lookup means a late verdict for a RELEASED call can never
/// resurrect it from the replica store via on-demand reclaim.
async fn reaper_verdict_gate(
    ctx: &Arc<RouterCtx>,
    event: &CallEvent,
    call_ref: &str,
    now_ms: i64,
) -> Gate {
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
                discharge_as_own(ctx, call_ref, now_ms).await;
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

/// Whether this node's store holds a body of `call_ref`, as its backup or as
/// its primary: the call lives on, here or elsewhere.
async fn holds_a_record(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.state.peek_replica(call_ref).await.is_ok()
        || ctx.state.peek_reclaimable(call_ref).await.is_ok()
}

/// The live call for an in-dialog event: resident (a parked one armed), or
/// materialised as an acting-backup takeover (`bak:`), or — for a ref this
/// node is primary for — as an on-demand reclaim (`pri:`), the in-dialog
/// request that races the bulk sweep on a rebooted primary, written as every
/// reclaim is (ADR-0047 D7). `None` = a genuine orphan, or a deferred
/// terminal this call just discharged through the reclaim funnel (CDR written,
/// delete propagated); the request then draws the orphan 481 (ADR-0020 X3).
async fn resident_or_materialised(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    answered: bool,
) -> Option<Call> {
    let first = materialise_after(ctx, call_ref, Origin::Takeover, answered).await;
    let disposition = match first {
        Materialised::Refused(Reason::NotBackupRole) => {
            let reclaimed = materialise(ctx, call_ref, Origin::Reclaim).await;
            if let Materialised::Served { call, .. } = &reclaimed {
                super::reclaim::announce_reclaim(ctx, call.clone());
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

/// Whether `event` is an ACK or a BYE request. An ACK reaching the router
/// proves its sender holds a final: a 2xx, or a refusal no transaction here
/// holds, since the transaction layer absorbs the ACK of a non-2xx on the
/// INVITE's own transaction (RFC 3261 §17.2.1). A BYE ends the dialog it names,
/// early or confirmed (§15). After either, a provisional to the INVITE tells
/// its sender nothing.
fn answered(event: &CallEvent) -> bool {
    matches!(event, CallEvent::Sip { message, .. }
        if matches!(message.as_ref(), SipMessage::Request(r)
            if matches!(r.method(), Method::Ack | Method::Bye)))
}

/// A request the router answered on a live call's behalf is still a message
/// of the call's: the ring records it and the answer as a turn of their own,
/// and the record lands — also without a ring when the answer `changed` the
/// record (a request taken in order sets its dialog's last CSeq), which is
/// then written to the change log for the answer to wait on (ADR-0055 §3).
fn record_refusal(
    ctx: &RouterCtx,
    call: Call,
    leg_id: &str,
    event: &CallEvent,
    answer: Option<&sip_message::SipResponse>,
    changed: bool,
    now_ms: i64,
) {
    let ring = crate::message_ring::Ring::of(&ctx.config);
    let req = match event {
        CallEvent::Sip { message, .. } => match message.as_ref() {
            SipMessage::Request(req) => Some(req),
            SipMessage::Response(_) => None,
        },
        _ => None,
    };
    let call = match (ring, req) {
        (Some(ring), Some(req)) => {
            let mut call = ring.refused(call, leg_id, req, answer, now_ms);
            call::helpers::seal_turn(&mut call);
            call
        }
        _ if changed => call,
        _ => return,
    };
    if changed {
        ctx.state.write(call);
    } else {
        ctx.state.update(call);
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
        SipMessage::Request(req) => super::reply_to::reply_to(req, *src),
        SipMessage::Response(_) => *src,
    };
    let home = sip_txn::HomeId::new(*home);
    behind_the_write(ctx, call_ref, Rider::Answer(answer, dest, home)).await;
}
