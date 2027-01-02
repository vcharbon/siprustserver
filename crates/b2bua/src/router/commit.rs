//! The turn commit (ADR-0055 §3): the one tail of a call's turn. It sends
//! the turn's unheld answers through the node's book (ADR-0063 §2), which
//! keeps them once the turn's entry is on the call's outbox, holds the
//! landed record to the record-size cap, persists it, reports the turn
//! `Logged`, takes in the turn what never leaves the node (timers, the CDR,
//! metrics, re-entries), queues everything the turn sends on the call's
//! outbox behind the write that records it, and ends the call once that
//! outbox drained, as its [`CommitKind`] states. Only the commit pushes on a
//! call's outbox and reports a turn's marks. A turn on the body a poll
//! watchdog read stuck, fenced off before its call's discharge, stops at the
//! next of the commit's fence checks (ADR-0057 §6). The model invariants and
//! the stated text a turn's messages left out are reported only for a turn
//! whose record the commit keeps: a turn a cap discards reads nothing. They,
//! and the turn's notes, precede the write, so one that gives way to the
//! backup's has reported them.

mod held;
mod own_lock;
mod rider;
mod send_home;
mod steps;
mod thaw_landing;
mod turn_entry;

use std::future::Future;
use std::sync::Arc;

use b2bua_core::rule_chain::message_cap::Window;
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use sip_message::{Method, SipMessage, SipRequest};

use super::departure::primary_departed;
use super::going_away;
use super::release::{release_call, ReleaseKind};
use super::turn_mark::{reach, TurnKind};
use super::RouterCtx;
use crate::effects::{
    BufferedObservabilityEffect, CriticalStateEffect, FireAndForgetEffect, HandlerEffects,
    HandlerResult, QuietTurn, SoftBoundedEffect,
};
use crate::store::{Measured, StoreError, TurnGuard};
use crate::turn_probe::TurnPoint;
use crate::turn_scope::TurnScope;
pub(super) use held::release_untaken;
use held::HeldCancel;
pub(super) use rider::{behind_the_write, Rider};
pub(super) use steps::Steps;
pub(super) use turn_entry::emit;
use turn_entry::TurnEntry;

/// How a landed turn persists the call and ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitKind {
    /// Replaces the live copy and writes nothing: the backup keeps the last
    /// write that changed the call.
    Quiet(QuietTurn),
    /// Replaces the live copy of a terminated call the turn does not remove,
    /// logging nothing.
    Update,
    /// Replaces the live copy of a call going away on a message that changed
    /// nothing of it ([`super::going_away`]), and writes nothing.
    Unchanged,
    /// Writes the record: `Terminating` too, whose teardown a reclaim racing
    /// the in-flight BYE resumes from the written `our_cseq`.
    Write,
    /// Ends the call: its CDR enqueued and its delete logged before any
    /// effect leaves (ADR-0020 X2: a kill then adds a second CDR, never loses
    /// one); released once its outbox drained.
    DeleteBeforeSend,
    /// Ends the call owing its caller the INVITE's non-2xx: the ended body
    /// written with its CDR enqueued, the delete logged once the outbox
    /// drained and the final left ([`super::owed_final`]).
    DeleteAfterDrain,
    /// A takeover copy's terminal while its primary lives (ADR-0020 X3): the
    /// body written back to the primary, which discharges it with its CDR;
    /// the wire the copy owes leaves from here, then the copy releases itself.
    /// A primary that departs first leaves the body to the departure sweep,
    /// one that neither returns nor departs to the reap.
    DeferToPrimary,
}

impl CommitKind {
    /// The turn ends the call here.
    fn removes(self) -> bool {
        matches!(self, Self::DeleteBeforeSend | Self::DeleteAfterDrain)
    }

    /// The turn neither writes nor ends the call's record.
    fn leaves_the_record(self) -> bool {
        matches!(self, Self::Quiet(_) | Self::Unchanged)
    }
}

/// What the landed result states about its persist and its end.
#[derive(Clone, Copy)]
struct Landed {
    quiet: Option<QuietTurn>,
    state: CallModelState,
    removes: bool,
    /// On a turn that removes the call, its caller's INVITE holds a rejection
    /// that may not have left: the turn sends something, or what sends it waits
    /// behind a write.
    rejection_unsent: bool,
}

impl Landed {
    /// `waiting` says whether the 487 the layer holds for this turn's CANCEL,
    /// or a final an earlier turn queued, is still to leave: asked only of a turn
    /// that removes the call, as it takes the lock every call's outbox shares.
    fn of(result: &HandlerResult, waiting: impl FnOnce() -> bool) -> Self {
        let fx = &result.effects;
        let removes = fx.critical.iter().any(|e| matches!(e, CriticalStateEffect::RemoveCall));
        Self {
            quiet: crate::rule_chain::quiet_turn::class(result),
            state: result.call.state,
            removes,
            rejection_unsent: removes
                && result.call.a_leg.invite_rejection().is_some()
                && (!fx.outbound.is_empty() || waiting()),
        }
    }
}

/// Where the call lives.
#[derive(Clone, Copy)]
enum Residency {
    Primary,
    /// A takeover copy whose primary lives.
    Copy,
    /// A takeover copy whose primary departed: it ends the call itself, as a
    /// primary does (ADR-0047 D8).
    OrphanedCopy,
}

impl Residency {
    fn of(ctx: &RouterCtx, call_ref: &str) -> Self {
        if !ctx.state.is_takeover(call_ref) {
            Self::Primary
        } else if primary_departed(ctx, call_ref) {
            Self::OrphanedCopy
        } else {
            Self::Copy
        }
    }
}

/// The commit of a turn that landed `landed` on a call living as `residency`
/// states, read only for a terminated record. A quiet turn is `Active` with
/// no critical effect but its own rung
/// ([`crate::rule_chain::quiet_turn::class`]), so it ends neither the call
/// nor a takeover.
fn classify(landed: Landed, residency: impl FnOnce() -> Residency) -> CommitKind {
    if let Some(kind) = landed.quiet {
        return CommitKind::Quiet(kind);
    }
    if landed.state == CallModelState::Terminated && matches!(residency(), Residency::Copy) {
        return CommitKind::DeferToPrimary;
    }
    match (landed.removes, landed.rejection_unsent, landed.state) {
        (true, true, _) => CommitKind::DeleteAfterDrain,
        (true, false, _) => CommitKind::DeleteBeforeSend,
        (false, _, CallModelState::Active | CallModelState::Terminating) => CommitKind::Write,
        (false, _, CallModelState::Terminated) => CommitKind::Update,
    }
}

/// Whether the turn's entry releases the 487 to the caller's INVITE for the
/// `cancel` it took: that of a setup cancelled during its decision left with
/// [`commit_cancel`]'s.
fn ends_her_invite(cancel: Option<&HeldCancel>, call: &Call) -> bool {
    cancel.is_some_and(|c| !c.in_dialog) && !call.setup_cancelled
}

/// A turn's result landed on its call and classified, before its write.
struct Prepared<'a> {
    /// The landed record, shared with the store from its write on: what
    /// follows only reads it.
    call: Arc<Call>,
    effects: HandlerEffects,
    /// The turn's unheld answers, taken back unless its entry reaches the
    /// call's outbox.
    admission: super::unheld_book::TurnAdmission<'a>,
    commit: CommitKind,
    kind: TurnKind,
    cdr: bool,
    awaited_before: bool,
    /// The request the turn handled, when it handled one.
    received: Option<&'a SipRequest>,
    ack: Option<String>,
    cancel: Option<HeldCancel>,
}

impl Prepared<'_> {
    /// The turn writes its call's record.
    fn writes(&self) -> bool {
        self.commit == CommitKind::Write
    }
}

/// Commit the handler `result` of the turn `guard` holds the call of, which
/// must be the call `result` lands: another call's lands nothing and is counted
/// (`own_lock`). `turn` names what the
/// turn handled, for a model-invariant violation, and `trigger` is the event
/// it handled, when it handled one. `notes` is the turn's scope when its
/// notes are still undrained: they are drained once the record-size cap held
/// the landed record, and drained as a discarded turn's when it tripped
/// (`super::record_cap`): the turn then fails before its write. A turn the
/// thaw fence holds or rechecks lands once the call's backup caught up, and
/// not at all when that backup wrote the call meanwhile (`thaw_landing`):
/// the request `trigger` carries is then left unanswered for its next copy.
/// Nor does a turn whose write gives way to one that backup had stored past
/// the copy the turn read (`persist`): the two copies meet. `false`
/// when it tripped or landed nothing, so no outbox entry took what the layer
/// holds for `trigger` (`release_untaken`).
pub async fn commit_turn(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    result: HandlerResult,
    now_ms: i64,
    turn: &(dyn std::fmt::Display + Sync),
    trigger: Option<&CallEvent>,
    notes: Option<&mut TurnScope>,
) -> bool {
    let call_ref = guard.call_ref();
    let checked = thaw_landing::reads_the_store(ctx, call_ref);
    if checked && Box::pin(thaw_landing::superseded(ctx, call_ref)).await {
        drop(result);
        return land_nothing(ctx, trigger, notes).await;
    }
    let prepared = match prepare(ctx, guard, result, now_ms, trigger) {
        Ok(prepared) => prepared,
        Err(Unlanded::Fenced) => {
            drain_notes(ctx, call_ref, notes);
            return true;
        }
        Err(Unlanded::AnothersLock) => return land_nothing(ctx, trigger, notes).await,
    };
    match super::record_cap::hold(ctx, &prepared.call, prepared.writes(), trigger) {
        Ok(measured) => {
            if checked && !prepared.commit.leaves_the_record() {
                thaw_landing::records(ctx, call_ref);
            }
            report_model(ctx, call_ref, &prepared, turn);
            drain_notes(ctx, call_ref, notes);
            let landed = write_and_send(ctx, guard, prepared, measured, now_ms).await;
            if !landed {
                Box::pin(thaw_landing::relinquish(ctx, trigger)).await;
            }
            landed
        }
        Err(tripped) => {
            drop(prepared);
            if let Some(scope) = notes {
                super::notes::drain_discarded(ctx, scope);
            }
            let safepoint = ctx.state.peek(call_ref);
            let in_hand = trigger.filter(|event| !opens_the_call(event));
            let fail = super::tripped::fail_turn(ctx, guard, in_hand, tripped, safepoint, now_ms);
            Box::pin(fail).await;
            false
        }
    }
}

/// Discard the turn of `trigger`, its result dropped: its notes drain as a
/// discarded turn's and its request is let go. `false`, as [`commit_turn`]
/// returns for it.
async fn land_nothing(
    ctx: &RouterCtx,
    trigger: Option<&CallEvent>,
    notes: Option<&mut TurnScope>,
) -> bool {
    if let Some(scope) = notes {
        super::notes::drain_discarded(ctx, scope);
    }
    Box::pin(thaw_landing::relinquish(ctx, trigger)).await;
    false
}

/// Drain the notes of the turn whose scope is `notes`, when undrained.
fn drain_notes(ctx: &RouterCtx, call_ref: &str, notes: Option<&mut TurnScope>) {
    if let Some(scope) = notes {
        super::notes::drain(ctx, call_ref, scope);
    }
}

/// Commit `result`, the safepoint of `call_ref`'s failed turn, past a
/// per-call cap ([`super::tripped::fail_turn`]) or panicked
/// ([`super::panicked`]), as [`commit_turn`] does with the record-size cap
/// off: the record is the call before that turn, its event settled. It gives
/// way to the backup's write as a turn does; the request the failed turn took
/// is its caller's to answer or let go.
pub(super) async fn commit_safepoint(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    result: HandlerResult,
    now_ms: i64,
    turn: &(dyn std::fmt::Display + Sync),
) {
    let call_ref = guard.call_ref();
    if let Ok(prepared) = prepare(ctx, guard, result, now_ms, None) {
        report_model(ctx, call_ref, &prepared, turn);
        write_and_send(ctx, guard, prepared, None, now_ms).await;
    }
}

/// Whether `event` is the caller's initial INVITE, the request outside any
/// dialog that opens the call (RFC 3261 §12.1): its final is the teardown's.
fn opens_the_call(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(r) = message.as_ref() else { return false };
    *r.method() == Method::Invite && r.to().tag().is_none()
}

/// Why a turn's result lands nowhere.
enum Unlanded {
    /// The turn runs on a body fenced off ([`fenced`]).
    Fenced,
    /// The result is another call's than the lock the turn holds
    /// ([`own_lock`]).
    AnothersLock,
}

/// Land `result` on the call `guard` holds and classify its commit.
fn prepare<'a>(
    ctx: &'a Arc<RouterCtx>,
    guard: &TurnGuard,
    result: HandlerResult,
    now_ms: i64,
    trigger: Option<&'a CallEvent>,
) -> Result<Prepared<'a>, Unlanded> {
    let call_ref = guard.call_ref();
    if fenced(ctx, call_ref) {
        return Err(Unlanded::Fenced);
    }
    if !own_lock::holds(ctx, guard, &result.call) {
        return Err(Unlanded::AnothersLock);
    }
    let message = trigger.and_then(|e| match e {
        CallEvent::Sip { message, .. } => Some(message.as_ref()),
        _ => None,
    });
    let received = message.and_then(|m| match m {
        SipMessage::Request(r) => Some(r),
        SipMessage::Response(_) => None,
    });
    let (ack, cancel) = trigger.map_or((None, None), held::of);
    let (result, admission) = super::unheld_book::admit_turn(ctx, result, now_ms);
    let config = ctx.landing_config_of(&result.call);
    let mut result = crate::landing::land(result, &ctx.landing_under(&config), now_ms);
    super::dialled_peer::name(ctx, &mut result);
    let kind = TurnKind::of(&result, received);
    let resident = ctx.state.resident(call_ref);
    let awaited_before = resident.as_ref().is_some_and(|c| !c.awaited.is_empty());
    let waiting =
        || ends_her_invite(cancel.as_ref(), &result.call) || ctx.outboxes.holds_refusal(call_ref);
    let mut commit = classify(Landed::of(&result, waiting), || Residency::of(ctx, call_ref));
    if commit == CommitKind::Write
        && going_away::unwritten(trigger, resident.as_deref(), &result.call)
    {
        commit = CommitKind::Unchanged;
        result.call = going_away::within_the_cap(ctx, resident.as_deref(), result.call);
    }
    let cdr =
        result.effects.buffered.iter().any(|e| matches!(e, BufferedObservabilityEffect::WriteCdr));
    let HandlerResult { call, effects } = result;
    let call = Arc::new(call);
    Ok(Prepared {
        call,
        effects,
        admission,
        commit,
        kind,
        cdr,
        awaited_before,
        received,
        ack,
        cancel,
    })
}

/// Report what the `prepared` turn of `call_ref` states against the model,
/// before its write: the stated text its messages left out, a defect of the
/// model that stated it whichever node sends them, and the model invariants
/// of its record against the one the previous turn landed. `turn` names what
/// the turn handled.
fn report_model(
    ctx: &RouterCtx,
    call_ref: &str,
    prepared: &Prepared<'_>,
    turn: &(dyn std::fmt::Display + Sync),
) {
    for eff in &prepared.effects.buffered {
        if let BufferedObservabilityEffect::StatedTextSkipped { detail } = eff {
            crate::model_invariants::stated_text_skipped(&ctx.metrics, &prepared.call, detail);
        }
    }
    if ctx.config.model_invariants {
        let before = ctx.state.resident(call_ref);
        let turn_record = crate::model_invariants::Turn {
            before: before.as_deref(),
            after: &prepared.call,
            received: prepared.received,
            sent: &prepared.effects.outbound,
        };
        crate::model_invariants::check(&turn_record, turn, &ctx.metrics);
    }
}

/// Write the `prepared` turn's record, `measured` when the record-size cap
/// held it, and queue what it sends behind the write. `false` when the write
/// gave way to the backup's ([`persist`]): the turn sends and arms nothing.
async fn write_and_send(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    prepared: Prepared<'_>,
    measured: Option<Measured>,
    now_ms: i64,
) -> bool {
    let Prepared {
        call,
        effects,
        admission,
        commit,
        kind,
        cdr,
        awaited_before,
        received,
        ack,
        cancel,
    } = prepared;
    let call_ref = guard.call_ref();
    if fenced(ctx, call_ref) {
        return true;
    }
    let written = persist(ctx, guard, &call, commit, cdr, measured, now_ms).await;
    let Ok(wrote) = written else { return false };
    let version = ctx.state.topology(call_ref).map_or((0, 0), |t| (t.gen, t.bak_gen));
    reach(ctx, call_ref, TurnPoint::Logged, version, wrote, kind, None).await;
    super::quiesced::rearm_after_answer(ctx, call_ref, awaited_before, &call).await;
    let mark = (version, wrote, kind);

    if commit == CommitKind::DeferToPrimary {
        // What the copy owes the wire is not deferred: the final that ends the
        // caller's INVITE and the hop-by-hop ACK toward the callee leave from
        // the node that took the event, or the peers wedge on Timer B / Timer
        // H. A primary read dead is not there to release the call's keys:
        // they leave with the wire, and the CDR still waits for the primary.
        let (limiter_releases, callouts) = if super::dead_verdict::primary_read_dead(ctx, call_ref)
        {
            (limiter_keys(effects.soft), crate::anchor::releases_in(effects.fire_and_forget))
        } else {
            (Vec::new(), Vec::new())
        };
        observe(ctx, &call, &effects.buffered, commit, now_ms).await;
        let entry = TurnEntry {
            ack,
            cancel,
            limiter_releases,
            callouts,
            ..TurnEntry::new(ctx, call_ref, call, now_ms, effects.outbound, mark)
        };
        if fenced(ctx, call_ref) {
            return true;
        }
        note_rewrites(ctx, &effects.buffered);
        push(ctx, call_ref, entry).await;
        admission.sent(ctx);
        ctx.outboxes.drained(guard).await;
        release_call(ctx, guard, ReleaseKind::SelfRelease { ended: true }).await;
        return true;
    }
    let mut relinquish = Vec::new();
    for eff in effects.critical {
        match eff {
            CriticalStateEffect::ScheduleTimer(entry) => {
                if crate::trace::sampled(&call) {
                    crate::trace::emit::timer_arm(&call, now_ms, &entry);
                }
                let incarnation = Some(call.incarnation().to_string());
                ctx.timers.schedule(entry, call_ref.to_string(), incarnation).await;
            }
            CriticalStateEffect::CancelTimer { key } => {
                if crate::trace::sampled(&call) {
                    crate::trace::emit::timer_cancel(&call, now_ms, &key);
                }
                ctx.timers.cancel(call_ref.to_string(), key).await
            }
            CriticalStateEffect::CancelAllTimers => {
                ctx.timers.cancel_all(call_ref.to_string()).await
            }
            CriticalStateEffect::RemoveCall => {}
            CriticalStateEffect::RelinquishAnsweredInvite { via } => relinquish.push(via),
        }
    }
    observe(ctx, &call, &effects.buffered, commit, now_ms).await;
    // Sent SIP is liveness too (ADR-0020 X4): a turn that puts a message on
    // the wire stamps the ledger alongside received traffic, so the reaper
    // never preempts a teardown legitimately waiting on a slow peer. A
    // terminated result is being released and stamps nothing.
    if !effects.outbound.is_empty() && call.state != CallModelState::Terminated {
        ctx.state.touch(call_ref, now_ms);
    }
    if commit.removes() {
        ctx.late_pracks.remember(&call, now_ms);
        ctx.metrics.observe_call_window(Window::of(&call));
    }
    let incarnation = call.incarnation().to_string();
    let (reentries, callouts): (Vec<_>, Vec<_>) = effects
        .fire_and_forget
        .into_iter()
        .partition(|e| matches!(e, FireAndForgetEffect::Reenter(_)));
    // A re-INVITE's first provisional follows the write that records it.
    let trying = received.filter(|r| *r.method() == Method::Invite && r.to().tag().is_some());
    let entry = TurnEntry {
        trying: trying.cloned(),
        ack,
        cancel,
        relinquish,
        limiter_releases: limiter_keys(effects.soft),
        callouts,
        ..TurnEntry::new(ctx, call_ref, call, now_ms, effects.outbound, mark)
    };
    if fenced(ctx, call_ref) {
        return true;
    }
    note_rewrites(ctx, &effects.buffered);
    push(ctx, call_ref, entry).await;
    admission.sent(ctx);
    if fenced(ctx, call_ref) {
        return true;
    }

    // A turn that ends the call releases it once its outbox drained: the call
    // stays resident and takes no turn until then.
    if commit.removes() {
        ctx.outboxes.drained(guard).await;
        if fenced(ctx, call_ref) {
            return true;
        }
        if commit == CommitKind::DeleteAfterDrain {
            ctx.state.log_delete(guard);
        }
        release_call(ctx, guard, ReleaseKind::Terminated).await;
    }
    for eff in reentries {
        if let FireAndForgetEffect::Reenter(ev) = eff {
            let _ = ctx.reentry_tx.send(ev.stamped(&incarnation));
        }
    }
    true
}

/// Persist `call` as `commit` states, a write carrying the body `measured`
/// built. A commit that ends the call enqueues its CDR (`cdr`) first: a record
/// here that reads ended has its CDR written, and a CDR write that panics
/// leaves the call live for the reaper's verdict, which writes it (ADR-0020
/// X6), so it takes the place of whatever the call's backup stored: the call
/// is over on both sides. A write that leaves the call live gives way to one
/// the backup stored past the live copy, its ending included
/// ([`write_or_meet`](super::reclaim::write_or_meet)). `Ok` says whether the
/// record was logged for the call's backup.
async fn persist(
    ctx: &RouterCtx,
    guard: &TurnGuard,
    call: &Arc<Call>,
    commit: CommitKind,
    cdr: bool,
    measured: Option<Measured>,
    now_ms: i64,
) -> Result<bool, StoreError> {
    let call_ref = guard.call_ref();
    if commit.removes() {
        if cdr {
            ctx.cdr.write(call, now_ms).await;
        }
        if fenced(ctx, call_ref) {
            return Ok(false);
        }
    }
    match commit {
        CommitKind::Quiet(kind) => {
            ctx.state.update_quiet(Arc::clone(call));
            ctx.metrics.record_quiet_turn(kind.kind());
            Ok(false)
        }
        CommitKind::Unchanged => {
            ctx.state.update_quiet(Arc::clone(call));
            Ok(false)
        }
        CommitKind::Update => {
            ctx.state.update(guard, Arc::clone(call));
            Ok(false)
        }
        CommitKind::Write | CommitKind::DeferToPrimary => {
            super::reclaim::write_or_meet(ctx, guard, Arc::clone(call), measured)
        }
        CommitKind::DeleteAfterDrain => Ok(ctx.state.write(guard, Arc::clone(call))),
        CommitKind::DeleteBeforeSend => {
            ctx.state.update(guard, Arc::clone(call));
            let backed = ctx.state.backup_of(call_ref).is_some();
            ctx.state.log_delete(guard);
            Ok(backed)
        }
    }
}

/// Whether a turn committed as `commit` takes `eff` in itself. A turn that
/// ends the call enqueued its CDR at the persist; a copy deferring to its
/// primary leaves the CDR and the unrecorded termination to the primary's
/// discharge, which counts it. Stated text skipped is reported as the turn
/// landed.
fn takes(commit: CommitKind, eff: &BufferedObservabilityEffect) -> bool {
    let deferred = commit == CommitKind::DeferToPrimary;
    match eff {
        BufferedObservabilityEffect::WriteCdr => !commit.removes() && !deferred,
        BufferedObservabilityEffect::TerminationUnrecorded => !deferred,
        BufferedObservabilityEffect::StatedTextSkipped { .. }
        | BufferedObservabilityEffect::RewriteNoted(_) => false,
        BufferedObservabilityEffect::SecondFinalRefused { .. }
        | BufferedObservabilityEffect::ProvisionalAfterFinalRefused { .. }
        | BufferedObservabilityEffect::GoingAwayAbsorbed { .. }
        | BufferedObservabilityEffect::LegNotDialled { .. }
        | BufferedObservabilityEffect::EarlyDialogUntracked
        | BufferedObservabilityEffect::EarlyAnswerClosed
        | BufferedObservabilityEffect::AnchorSideClosed => true,
    }
}

/// Take in the buffered observability a turn committed as `commit` takes.
async fn observe(
    ctx: &RouterCtx,
    call: &Call,
    buffered: &[BufferedObservabilityEffect],
    commit: CommitKind,
    now_ms: i64,
) {
    for eff in buffered.iter().filter(|eff| takes(commit, eff)) {
        match eff {
            BufferedObservabilityEffect::WriteCdr => ctx.cdr.write(call, now_ms).await,
            BufferedObservabilityEffect::SecondFinalRefused { .. } => {
                ctx.metrics.bump_second_final_refused()
            }
            BufferedObservabilityEffect::ProvisionalAfterFinalRefused { .. } => {
                ctx.metrics.bump_provisional_after_final_refused()
            }
            BufferedObservabilityEffect::GoingAwayAbsorbed { .. } => {
                ctx.metrics.bump_going_away_absorbed()
            }
            BufferedObservabilityEffect::TerminationUnrecorded => {
                ctx.metrics.bump_termination_unrecorded()
            }
            BufferedObservabilityEffect::LegNotDialled { past } => {
                ctx.metrics.record_leg_not_dialled(*past)
            }
            BufferedObservabilityEffect::EarlyDialogUntracked => {
                ctx.metrics.bump_early_dialogs_untracked()
            }
            BufferedObservabilityEffect::EarlyAnswerClosed => {
                ctx.metrics.bump_early_answers_closed()
            }
            BufferedObservabilityEffect::AnchorSideClosed => ctx.metrics.bump_anchor_sides_closed(),
            BufferedObservabilityEffect::StatedTextSkipped { .. }
            | BufferedObservabilityEffect::RewriteNoted(_) => {}
        }
    }
}

/// Hand the embedder's sink the rewrite point's notes on the messages a turn
/// queues behind its write: noted as they leave, never for a turn that sends
/// nothing.
fn note_rewrites(ctx: &RouterCtx, buffered: &[BufferedObservabilityEffect]) {
    for eff in buffered {
        if let BufferedObservabilityEffect::RewriteNoted(noted) = eff {
            ctx.note_rewrite(*noted);
        }
    }
}

/// The limiter keys the turn's `soft` effects release.
fn limiter_keys(soft: Vec<SoftBoundedEffect>) -> Vec<String> {
    soft.into_iter().map(|SoftBoundedEffect::ReleaseLimiter { key }| key).collect()
}

/// Commit `call` marked cancelled ([`Call::setup_cancelled`]), the setup a
/// CANCEL of `invite` reached while its routing decision was asked, with the
/// release of the CANCEL's held answers behind its write: the turn reports
/// `Logged` and `Left` as a handler turn does.
pub(super) async fn commit_cancel(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    call: &Call,
    invite: &SipRequest,
) {
    let call_ref = guard.call_ref();
    if fenced(ctx, call_ref) || !own_lock::holds(ctx, guard, call) {
        return;
    }
    let mut marked = call.clone();
    marked.setup_cancelled = true;
    let call = Arc::new(marked);
    let wrote = ctx.state.write(guard, Arc::clone(&call));
    let version = ctx.state.topology(call_ref).map_or((0, 0), |t| (t.gen, t.bak_gen));
    let kind = TurnKind::on_request();
    reach(ctx, call_ref, TurnPoint::Logged, version, wrote, kind, None).await;
    let now_ms = ctx.clock.now_ms();
    let home = ctx.config.home_index(call.a_leg.home.as_deref()).unwrap_or_default();
    let whence = (sip_txn::HomeId::new(home), call.a_leg.with().map(Arc::from));
    let entry = TurnEntry {
        cancel: Some(HeldCancel::of(invite, whence)),
        ..TurnEntry::new(ctx, call_ref, call, now_ms, Vec::new(), (version, wrote, kind))
    };
    if fenced(ctx, call_ref) {
        return;
    }
    push(ctx, call_ref, entry).await;
}

/// Whether this turn runs on the body a poll watchdog read stuck, whose call
/// the exit discharges without it: it stops here.
pub(super) fn fenced(ctx: &RouterCtx, call_ref: &str) -> bool {
    let fenced = ctx.dispatcher.fenced_here();
    if fenced {
        tracing::warn!(%call_ref, "a turn read stuck went on after its call's discharge: dropped");
    }
    fenced
}

/// Queue `entry` on `call_ref`'s outbox behind the call's latest write, and
/// note it there when it holds the caller's non-2xx.
/// The entry is boxed before the future starts: no turn's future holds it.
fn push<'a>(
    ctx: &'a Arc<RouterCtx>,
    call_ref: &'a str,
    entry: TurnEntry,
) -> impl Future<Output = ()> + Send + 'a {
    let refuses = entry.refuses_the_caller() || entry.cancel.as_ref().is_some_and(|c| !c.in_dialog);
    let effects: super::outbox::Effects = Box::new(|released| Box::pin(entry.run(released)));
    async move {
        let wait = ctx.state.hold_target(call_ref);
        ctx.outboxes.push(call_ref, wait, effects).await;
        if refuses {
            ctx.outboxes.note_refusal(call_ref);
        }
    }
}

#[cfg(test)]
mod cdr_first_tests;
#[cfg(test)]
mod gives_way_tests;
#[cfg(test)]
mod queued_final_tests;
#[cfg(test)]
mod tests;
