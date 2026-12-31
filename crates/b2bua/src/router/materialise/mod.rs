//! Materialisation: a stored replica becomes the live copy this node serves,
//! and everything serving it needs is re-armed. One decision and one
//! post-materialise list for every entry path — the reactive takeover, the
//! on-demand reclaim, the bulk reboot sweep — so no path holds a hole another
//! closed.
//!
//! Per-call timers live in this node's `TimerService`, not in the replicated
//! call; a copy materialised from a replica arrives with no live timers here,
//! and its serialised intents (`call.timers`, which IS replicated) re-arm into
//! the local driver exactly once, on the materialisation that created the copy.
//! Each entry re-arms under its key and generation; a later rule-emitted
//! `ScheduleTimer` for the same key supersedes the restored entry.
//!
//! The caller holds the per-call lock. In order:
//! 1. residency — a call already live is handed back untouched
//!    ([`Materialised::Resident`]); its timers are live and never re-armed. A
//!    parked one is armed first ([`arm`]) and handed back as served, except
//!    to a parking reclaim, which leaves it parked;
//! 2. the store read the origin names — `bak:{primary}` for a takeover,
//!    `pri:{self}` for a reclaim — each miss a typed [`Reason`] the caller's
//!    orphan path answers (481 for a request, drop for a response);
//! 3. the state check — a takeover refuses a `Terminated` replica (the image of
//!    a call that already ended, kept for its primary to meet or reclaim;
//!    serving it would re-arm timers and run rules on a released copy) and
//!    serves a `Terminating` one, which still owes the teardown's end; a
//!    reclaim discharges a body that is over for its primary
//!    ([`over_for_its_primary`]) through the reclaim funnel instead of
//!    re-serving a dead dialog, `Terminating` forced terminal (ADR-0020 X3);
//! 4. `reanchor` — every instant of the copy moved into this node's clock
//!    frame by the persisted skew offset (ADR-0055 §9), right after the read;
//!    an undecided copy owes its limiter key's release
//!    (`undecided::owe_unrecorded_admit`); then `forget_keepalive_probes`
//!    (again at a parked call's arming) and `sanitize_restored_timers` bound
//!    the keepalive, and
//!    `ring_deadline::arm_unrung_after_restore` arms, from its INVITE, the ring
//!    deadline of an unanswered leg that opened a dialog with no ring on
//!    record: step 8 does not send its INVITE again;
//! 5. the residency insert through the store; a parking reclaim stops here,
//!    the call parked unarmed until [`arm`] runs the rest. The bulk park reads
//!    and judges the body itself and enters at the bounds of step 4
//!    ([`place_parked`]): it waits for nothing;
//! 6. `timers.restore`;
//! 7. takeover only: each confirmed dialog's ACK of the 2xx its last INVITE
//!    took, sent again within 64·T1 of the turn that composed it
//!    ([`owed_acks`]): the dead node may never have sent it. A reclaim sends
//!    none: its record may be behind what a takeover copy sent (ADR-0055 §8),
//!    and a later copy of the 2xx draws the rules' re-ACK (RFC 3261 §13.2.2.4);
//! 8. **seed** — the in-flight transactions the record names, the answered
//!    INVITEs whose 2xx it retains, the re-INVITE refusals whose ACK it
//!    awaits, every non-INVITE request record's client and server halves
//!    ([`seeds::seeds_for`]) and every answered non-INVITE
//!    request still Completed ([`seeds::answered_seeds`]), and the INVITEs
//!    Timer B ended ([`given_up_dialled`]), are rebuilt in the
//!    transaction layer, on every origin, so the layer owns their ACKs, their
//!    Timer D / E / G / L and the copies of their requests; the requests the
//!    call awaits answers to are queued to be sent again ([`super::resend`]);
//! 9. takeover only: `mark_takeover` + `watch_self_release`, so the copy is
//!    shed once the transactions it serves — the seeds among them — clear
//!    (ADR-0014); the watch is armed after the seeds so it cannot fire on a
//!    copy that is about to hold one;
//! 10. metrics and the takeover episode line.
//!
//! The caller that holds a datagram then re-offers it ([`reoffer_trigger`]): a
//! response no client transaction matched, a CANCEL, or an INVITE the record
//! names is processed by the layer against the transactions it now holds, and
//! a match ends the turn — the layer's re-emission is the event the rules see.
//! The offer is made on every turn, not only the one that materialised: a
//! datagram the layer emitted between the trigger and the seeds queues behind
//! it on the per-call FIFO and finds the copy resident.
//!
//! An on-demand reclaim is not a takeover: the call is this node's own, so no
//! mark and no watch. A call never imported into `pri:{self}` (its only copy is
//! the peer's `bak:{self}`) is a genuine miss here.

mod given_up_dialled;
mod met_seeds;
mod named_requests;
mod owed_acks;
mod received_request;
mod rejected_dialled;
mod seed_images;
mod seeds;
mod settled_request;
mod trigger;
mod unsent;
pub(in crate::router) use given_up_dialled::holds_cancel_on;
pub(in crate::router) use met_seeds::{answered_invite_seeds, dialled_invite_seeds};
pub(in crate::router) use named_requests::names_request_in_flight;
pub(in crate::router) use rejected_dialled::rejected_dialled_seeds;
pub(in crate::router) use seed_images::unreadable_seed_image;
pub(in crate::router) use seeds::{
    caller_invite_key, names_caller_invite, names_server_branch, names_unanswered_caller_invite,
    rejected_seed, relayed_server_key, seeds_for,
};
pub(in crate::router) use settled_request::answer_copy;
pub(in crate::router) use trigger::Trigger;
pub(in crate::router) use unsent::unsent_seeds;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use call::helpers::TERMINATING_TIMEOUT_MS;
use call::{Call, CallModelState, QueuedRequest, TimerEntry, TimerType};
use sip_message::{Method, SipMessage};
use sip_txn::{HomeId, Reoffer};

use sip_net::stream::TrustZone;

use super::dialled_peer::sender_of;
use super::placed_seeds;
use super::reclaim::format_pb;
use super::restore_hygiene::{
    forget_keepalive_probes, reanchor, sanitize_restored_timers, Smoothing,
};
use super::RouterCtx;
use crate::rules::actions::possibly_confirmed;
use crate::store::{Enveloped, MaterialiseOrigin, ReplicaMiss, TurnGuard};
use crate::turn_probe::SharedStep;
use b2bua_sdk::event::CallEvent;

/// Which entry path is materialising: the whole axis of behaviour (spec D5).
#[derive(Debug, Clone, Copy)]
pub(super) enum Origin {
    /// An acting-backup takeover of a crashed peer's call, read from
    /// `bak:{primary}`: the copy is marked and watched for self-release.
    Takeover,
    /// This node re-serving its own call from `pri:{self}`, armed at once: a
    /// straggler or an on-demand reclaim.
    Reclaim,
    /// The bulk reboot reclaim's first pass over `pri:{self}`: the call is
    /// made resident and parked, nothing armed, so nothing of it leaves the
    /// node until [`arm`] runs (ADR-0055 §8).
    Park,
}

impl From<Origin> for MaterialiseOrigin {
    fn from(origin: Origin) -> Self {
        match origin {
            Origin::Takeover => MaterialiseOrigin::Takeover,
            Origin::Reclaim | Origin::Park => MaterialiseOrigin::Reclaim,
        }
    }
}

/// Why no call was served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    /// A takeover read of a ref this node is primary for.
    NotBackupRole,
    /// A reclaim read of a ref this node backs up.
    NotPrimaryRole,
    /// No body in the partition (never replicated, expired, or no replicating
    /// store wired).
    NoReplica,
    /// The body does not decode as a `Call`.
    Decode,
    /// A terminal body: refused on a takeover, discharged on a reclaim.
    Terminated,
    /// A body that does not rebuild its caller's INVITE, or holds an image a
    /// seed names that does not read, discharged (ADR-0052 §11).
    Unrecoverable,
}

/// The disposition of one [`materialise`] call.
#[derive(Debug)]
pub(super) enum Materialised {
    /// Freshly materialised on this call: inserted, timers re-armed, and for a
    /// takeover marked and watched. `seeded` counts the seeds the layer took
    /// — one whose branch a transaction here already held is not among them —
    /// and is `None` when the layer could not be asked (it has closed).
    Served { call: Call, seeded: Option<usize> },
    /// Already live on this node; nothing was re-armed.
    Resident(Call),
    /// Freshly made resident by a parking reclaim, nothing armed: the resident
    /// copy, its limiter change counter in its new epoch.
    Parked(Call),
    /// Not served; the caller's orphan path answers.
    Refused(Reason),
}

/// `read` once a turn probe's `hold` is waited out, boxed: the read crosses
/// the hold's await inside the box, so the caller's future holds a pointer
/// where an unprobed worker's holds nothing.
fn held_read<T: Send + 'static>(
    hold: crate::turn_probe::Hold,
    read: T,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>> {
    Box::pin(async move {
        hold.await;
        read
    })
}

/// Materialise `call_ref` from the partition `origin` names (module doc). The
/// caller holds the per-call lock.
pub(super) async fn materialise(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    origin: Origin,
) -> Materialised {
    materialise_after(ctx, guard, origin, Trigger::default()).await
}

/// [`materialise`], after the event `trigger` describes. A takeover whose
/// trigger shows the caller took a final re-sends no provisional, which would
/// follow that final (RFC 3261 §13.3.1.1); one a dialog's 2xx copy draws
/// sends that dialog no ACK of its own ([`owed_acks`]).
pub(super) async fn materialise_after(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    origin: Origin,
    trigger: Trigger,
) -> Materialised {
    let call_ref = guard.call_ref();
    if let Some(live) = ctx.state.peek(call_ref) {
        if let Origin::Park = origin {
            return Materialised::Resident(live);
        }
        return match arm(ctx, call_ref, None).await {
            Some((call, seeded)) => Materialised::Served { call, seeded },
            None => Materialised::Resident(live),
        };
    }
    if let Origin::Park = origin {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Park(call_ref));
    }
    let read = match origin {
        Origin::Takeover => {
            let read = ctx.state.peek_replica(call_ref).await;
            match ctx.turn_probe.takeover_read(&ctx.config.self_ordinal, call_ref) {
                None => read,
                Some(hold) => held_read(hold, read).await,
            }
        }
        Origin::Reclaim | Origin::Park => ctx.state.peek_reclaimable(call_ref).await,
    };
    let (Enveloped { mut call, topology }, skew_offset_ms) = match read {
        Ok(hit) => hit,
        Err(miss) => return Materialised::Refused(refusal(origin, miss)),
    };
    reanchor(&mut call, skew_offset_ms);
    let now_ms = ctx.clock.now_ms();
    match origin {
        Origin::Takeover if call.state == CallModelState::Terminated => {
            ctx.metrics.bump_repl_takeover_refused_terminated();
            ctx.state.note_takeover(call_ref, "refused_terminated");
            return Materialised::Refused(Reason::Terminated);
        }
        Origin::Reclaim | Origin::Park if over_for_its_primary(&call) => {
            let ended = Enveloped::new(call, topology);
            let cause = super::ended_body::Cause::Reclaim;
            super::ended_body::pay(ctx, guard, cause, ended, now_ms).await;
            return Materialised::Refused(Reason::Terminated);
        }
        _ => {}
    }
    super::undecided::owe_unrecorded_admit(&mut call);
    let copy = Enveloped::new(call, topology);
    if !super::unrecoverable::copy_recoverable(ctx, guard, &copy, origin.into(), now_ms).await {
        return Materialised::Refused(Reason::Unrecoverable);
    }
    if let Origin::Park = origin {
        return place_parked(ctx, copy, now_ms);
    }
    let Enveloped { call, topology } = restored(ctx, copy, origin, now_ms);
    let pb = format_pb(topology.as_ref());
    if !ctx.state.materialize_if_absent(Enveloped::new(call.clone(), topology), origin.into()) {
        return Materialised::Resident(ctx.state.peek(call_ref).unwrap_or(call));
    }
    if let (Origin::Reclaim, Some(fence)) = (origin, &ctx.thaw) {
        fence.reclaimed(call_ref);
    }
    let seeded = serve(ctx, call_ref, &call, now_ms, origin, &trigger).await;
    match origin {
        Origin::Takeover => {
            ctx.state.mark_takeover(call_ref);
            super::quiesced::watch(ctx, call_ref).await;
            ctx.metrics.bump_repl_takeover_hydrated();
            ctx.state.note_takeover(call_ref, "hydrated");
            ctx.state.note_takeover_count(call_ref, "seeded", seeded.unwrap_or(0) as u64);
        }
        Origin::Reclaim => {
            ctx.metrics.bump_repl_reclaimed();
            // A lone reclaim is rare by construction and gets its own line
            // (ADR-0026); the bulk sweep folds into its single summary.
            tracing::info!(
                node = observe::node(),
                call_ref,
                call_id = %call.a_leg.call_id,
                pb = %pb,
                timers = call.timers.len(),
                "straggler reclaim"
            );
        }
        Origin::Park => {}
    }
    // The resident copy is the authoritative one: it carries this node's own
    // root span ids when the call is traced (ADR-0026 §5).
    Materialised::Served { call: ctx.state.peek(call_ref).unwrap_or(call), seeded }
}

/// `copy`, read from the partition `origin` names and fit to serve, as this
/// node serves it from `now_ms` on: the keepalive probes it cannot carry on
/// forgotten, its timers sanitized, its ring deadline owed, and its leg-id
/// space the creating node's on a reclaim, one of its own on a takeover, whose
/// other owner is the dead primary.
fn restored(ctx: &RouterCtx, copy: Enveloped, origin: Origin, now_ms: i64) -> Enveloped {
    let Enveloped { mut call, topology } = copy;
    let (other_alive, leg_space) = match origin {
        Origin::Takeover => (false, call::LegSpace::Other),
        Origin::Reclaim | Origin::Park => (true, call::LegSpace::Creator),
    };
    let _ = forget_keepalive_probes(&mut call, now_ms, &ctx.relay_owner.ordinal, other_alive);
    let call_ref = call.call_ref.clone();
    sanitize_restored_timers(
        &mut call.timers,
        &call_ref,
        now_ms,
        ctx.config.keepalive_interval_sec.saturating_mul(1000),
        None,
    );
    crate::ring_deadline::arm_unrung_after_restore(&ctx.config, &mut call, seeds::drew_provisional);
    call.leg_space = leg_space;
    Enveloped::new(call, topology)
}

/// Make `copy`, this node's own call read from its partition, resident and
/// parked, nothing armed: `Parked`, or `Resident` when it is live already. The
/// caller holds the call's lock, found the copy live and readable
/// ([`record_reads`](super::unrecoverable::record_reads)), its instants in this
/// node's frame, and owes its unrecorded admit
/// ([`owe_unrecorded_admit`](super::undecided::owe_unrecorded_admit)).
pub(super) fn place_parked(ctx: &RouterCtx, copy: Enveloped, now_ms: i64) -> Materialised {
    let copy = restored(ctx, copy, Origin::Park, now_ms);
    let (call, call_ref) = (copy.call.clone(), copy.call.call_ref.clone());
    let step = |step: SharedStep<'_>| ctx.turn_probe.shared_step(&ctx.config.self_ordinal, step);
    step(SharedStep::Insert(&call_ref));
    let placed = ctx.state.materialize_if_absent(copy, Origin::Park.into());
    if placed {
        if let Some(fence) = &ctx.thaw {
            fence.reclaimed(&call_ref);
        }
        step(SharedStep::Placed(&call_ref));
        ctx.state.park(&call_ref);
        ctx.metrics.bump_repl_reclaimed();
    }
    let resident = ctx.state.peek(&call_ref).unwrap_or(call);
    match placed {
        true => Materialised::Parked(resident),
        false => Materialised::Resident(resident),
    }
}

/// Arm the resident `call` this node now serves: its ledger re-armed in the
/// timer service, a takeover's owed ACKs sent ahead of anything it seeds
/// ([`owed_acks`]), its transactions seeded, a sent request past its deadline
/// settled as the timeout it drew, the requests it awaits answers to sent
/// again on a turn of its own ([`super::resend`]). A reclaim's seeds, and a
/// takeover's whose `trigger` shows the caller answered, re-send no
/// provisional ([`seeds::without_provisional`]). A parked call's (`Park`) take
/// the place of the transaction a copy of its caller's INVITE holds
/// unanswered: the copy was left to them (`super::unrestored`). One that took
/// a CANCEL keeps its key and the 487 it holds, and an undecided call then
/// ends asking nothing. What the layer seeded, `None` when it could not be
/// asked.
async fn serve(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    call: &Call,
    now_ms: i64,
    origin: Origin,
    trigger: &Trigger,
) -> Option<usize> {
    // The answer deadlines of the requests sent again are the re-send's to
    // arm: one already past would read the answer as lost first.
    let resend = !call.awaited.is_empty() && call.state == call::CallModelState::Active;
    let mut timers: Vec<_> = call
        .timers
        .iter()
        .filter(|t| !(resend && crate::off_turn::resend::awaited_deadline(call, t.timer_type())))
        .cloned()
        .collect();
    if owes_a_bye(call) {
        put_the_backstop_behind_the_bye(&mut timers, now_ms);
    }
    ctx.timers.restore(timers, call_ref.to_string(), call.incarnation()).await;
    for ack in owed_acks::owed_acks(call, origin, now_ms, trigger) {
        Box::pin(super::commit::emit(ctx, call_ref, call, &ack, now_ms)).await;
    }
    let reads = seed_images::ImageReads::default();
    let mut seeds = seeds::seeds_reading(call, now_ms, &reads);
    seeds.extend(given_up_dialled::given_up_seeds(call, now_ms, &reads));
    for _ in 0..reads.cancels_rebuilt() {
        tracing::warn!(%call_ref, "a held CANCEL's image does not read: rebuilt from its INVITE");
        ctx.metrics.bump_held_cancel_rebuilt();
    }
    seeds.extend(seeds::answered_seeds(call, now_ms));
    seeds.extend(rejected_dialled::rejected_dialled_seeds(call, now_ms));
    if trigger.answered() || !matches!(origin, Origin::Takeover) {
        seeds = seeds::without_provisional(seeds);
    }
    let over = matches!(origin, Origin::Park).then(|| caller_invite_key(call)).flatten();
    let seeded = placed_seeds::seed_over(ctx, call, seeds, over).await;
    for timeout in seeds::overdue_sent(call, now_ms) {
        let _ = ctx.reentry_tx.send(timeout);
    }
    if resend {
        let _ = ctx.reentry_tx.send(super::resend::notice(call));
    }
    seeded
}

/// Leave the teardown's backstop in `timers` a whole term from `now_ms`: past
/// due beside the deadline the owed BYE leaves at, it could end the call first.
fn put_the_backstop_behind_the_bye(timers: &mut [TimerEntry], now_ms: i64) {
    let whole = now_ms.saturating_add(TERMINATING_TIMEOUT_MS);
    for t in timers.iter_mut().filter(|t| *t.timer_type() == TimerType::TerminatingTimeout) {
        t.fire_at = t.fire_at.max(whole);
    }
}

/// Arm the parked call `call_ref` (ADR-0055 §8): the keepalive probes it
/// cannot carry on forgotten (a meeting may have brought the live backup's),
/// its keepalives smoothed over the bulk cohort when `smoothing` names one,
/// then served as a fresh reclaim is ([`serve`]). The caller holds the
/// per-call lock. `None` when the call is not parked: it is armed already, or
/// gone.
pub(super) async fn arm(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    smoothing: Option<Smoothing>,
) -> Option<(Call, Option<usize>)> {
    if !ctx.state.unpark(call_ref) {
        return None;
    }
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Arm(call_ref));
    let mut call = ctx.state.peek(call_ref)?;
    let now_ms = ctx.clock.now_ms();
    if forget_keepalive_probes(&mut call, now_ms, &ctx.relay_owner.ordinal, true) {
        ctx.state.update_quiet(call.clone());
    }
    if smoothing.is_some() {
        sanitize_restored_timers(
            &mut call.timers,
            call_ref,
            now_ms,
            ctx.config.keepalive_interval_sec.saturating_mul(1000),
            smoothing,
        );
        ctx.state.update_quiet(call.clone());
    }
    let seeded = serve(ctx, call_ref, &call, now_ms, Origin::Park, &Trigger::default()).await;
    Some((call, seeded))
}

/// Re-offer `event` — a datagram the layer emitted with no transaction to
/// match it — against the transactions `call`'s materialisation seeded, as
/// arrived on the home it arrived on: it meets that home's alone (ADR-0079
/// §4). A
/// response no client transaction matched and a CANCEL are always re-offered:
/// a seeded client INVITE ACKs the final it was waiting for, a seeded server
/// INVITE answers the CANCEL 200 + 487. An INVITE is re-offered only when the
/// record names its branch as the caller's unanswered initial INVITE, a relayed
/// INVITE a peer already admitted or an INVITE whose 2xx it retains
/// ([`seeds::names_server_branch`]: a copy the seeded transaction absorbs, so
/// the rules never take it for a new request, never mint a second relay for
/// the round nor refuse its copy as glare); a non-INVITE
/// request only when the record names its branch as a request it relayed or
/// holds ([`named_requests::received_record`]: a copy of it is absorbed, never
/// relayed a second time) — a relay whose client transaction this node does
/// not hold is superseded instead: dropped from the record, and the copy
/// relayed afresh; any other request, a response a transaction here already
/// took, and any non-SIP event are the turn's to process. `Matched`: the layer re-emitted
/// whatever it owes, so this turn ends without running the rules; `Unmatched`
/// (a layer that cannot be asked included): the turn continues.
pub(super) async fn reoffer_trigger(
    ctx: &Arc<RouterCtx>,
    call: Call,
    event: &CallEvent,
    matched_client_txn: bool,
) -> Offered {
    let CallEvent::Sip { message, src, home, zone, .. } = event else {
        return Offered::Turn(Box::new(call));
    };
    let offer = match message.as_ref() {
        SipMessage::Response(_) => !matched_client_txn,
        SipMessage::Request(req) if req.method() == Method::Cancel => true,
        SipMessage::Request(req) if req.method() == Method::Invite => {
            seeds::names_server_branch(&call, req.top_via().branch().unwrap_or_default())
        }
        SipMessage::Request(req) if req.method() == Method::Ack => false,
        SipMessage::Request(req) => {
            let branch = req.top_via().branch().unwrap_or_default();
            match named_requests::received_record(&call, branch) {
                None => false,
                Some(record) => match record.branch() {
                    // A relay whose client transaction is another node's:
                    // its final follows that relay's Via there, so its
                    // originator's copy supersedes it and is relayed afresh.
                    Some(sent) if !ctx.txn.holds_client(sent).await.unwrap_or(false) => {
                        let call = named_requests::drop_superseded(call, branch);
                        return Offered::Turn(Box::new(call));
                    }
                    _ => true,
                },
            }
        }
    };
    if !offer {
        return Offered::Turn(Box::new(call));
    }
    let zone = zone.as_deref().and_then(|zone| TrustZone::new(zone).ok());
    let whose = (sender_of(event), zone);
    let offered = ctx.txn.reoffer_on((**message).clone(), *src, HomeId::new(*home), whose).await;
    match offered.unwrap_or(Reoffer::Unmatched) {
        Reoffer::Matched | Reoffer::Muted => Offered::Absorbed,
        Reoffer::Unmatched => Offered::Turn(Box::new(call)),
    }
}

/// What [`reoffer_trigger`] made of a turn's datagram.
pub(super) enum Offered {
    /// A transaction here took it, or its Call-ID's mute dropped it
    /// (ADR-0063 §4): the turn ends.
    Absorbed,
    /// The turn runs on the call, a relay the datagram supersedes dropped.
    Turn(Box<Call>),
}

/// Whether `call` names an INVITE transaction a live copy must serve at
/// `now_ms` — one a materialisation would seed ([`seeds::seeds_for`]): an
/// INVITE awaiting its final, whose bound and finals the copy owns, a 2xx
/// awaiting its ACK, whose retransmission ladder the copy resumes (RFC 3261
/// §13.3.1.4), or a non-2xx, the caller's or a re-INVITE's, repeated until its
/// ACK (§17.2.1).
pub(super) fn has_invite_to_serve(call: &Call, now_ms: i64) -> bool {
    seeds::seeds_for(call, now_ms).iter().any(|s| {
        matches!(
            s,
            sip_txn::TxnSeed::ClientInvite { .. }
                | sip_txn::TxnSeed::ServerInvite { .. }
                | sip_txn::TxnSeed::ServerAccepted { .. }
                | sip_txn::TxnSeed::ServerRejected { .. }
        )
    })
}

/// Whether the call's other owner may hold a copy taken over for an INVITE
/// transaction `call` names ([`has_invite_to_serve`]): one that ended since
/// was in flight when that copy was made.
pub(super) fn may_be_taken_over_for_an_invite(call: &Call) -> bool {
    has_invite_to_serve(call, i64::MIN)
}

/// Whether `call` names a transaction a live copy must serve — one a
/// materialisation would seed ([`seeds::seeds_for`]): an INVITE awaiting its
/// final, whose bound and finals the copy owns, a 2xx awaiting its ACK, whose
/// retransmission ladder the copy resumes (RFC 3261 §13.3.1.4), or a
/// non-INVITE request record open on either side — a request sent awaiting
/// its final, whatever its deadline, one received awaiting its answer. A
/// sent request past its deadline is still work: the copy settles it as its
/// timeout ([`seeds::overdue_sent`]).
pub(super) fn has_work_to_serve(call: &Call) -> bool {
    // No deadline has passed at the earliest instant.
    !seeds::seeds_for(call, i64::MIN).is_empty()
}

/// Whether nothing is left of `call` for the primary that takes it back to
/// serve: it ended, or it is ending and owes no party a message still to
/// compose, a BYE ([`owes_a_bye`]) or its caller's final (ADR-0022). What its
/// last turn composed leaves without a live copy (`unsent_seeds`).
pub(super) fn over_for_its_primary(call: &Call) -> bool {
    match call.state {
        CallModelState::Terminated => true,
        CallModelState::Terminating => {
            !owes_a_bye(call) && call.a_leg.invite_final_sent().is_some()
        }
        _ => false,
    }
}

/// Whether a dialog of `call` waits for a BYE of this stack that no turn has
/// composed: one queued behind the ACK of its 2xx (RFC 3261 §15) or behind this
/// stack's own NOTIFY, or one a caller dialog held possibly confirmed is due.
fn owes_a_bye(call: &Call) -> bool {
    let mut dialogs =
        std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|leg| leg.dialogs.iter());
    possibly_confirmed::holds_any(call)
        || dialogs.any(|d| d.queued.iter().any(|q| matches!(q.request, QueuedRequest::Bye { .. })))
}

/// The typed miss of the store read, named from the origin's side.
fn refusal(origin: Origin, miss: ReplicaMiss) -> Reason {
    match (origin, miss) {
        (Origin::Takeover, ReplicaMiss::WrongRole) => Reason::NotBackupRole,
        (Origin::Reclaim | Origin::Park, ReplicaMiss::WrongRole) => Reason::NotPrimaryRole,
        (_, ReplicaMiss::Absent) => Reason::NoReplica,
        (_, ReplicaMiss::Undecodable) => Reason::Decode,
    }
}
