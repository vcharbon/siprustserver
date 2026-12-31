//! Where a copy of the call the other owner wrote meets the live copy here
//! (ADR-0055 §7). The copy that contains the other is taken whole, the
//! other's exempt fields merged in; two copies that diverged end the call
//! cleanly ([`super::diverged`]). A meeting is not this node's write: the
//! live copy is replaced without a bump of this node's axis
//! ([`CallState::update_quiet`](crate::store::CallState::update_quiet)) and
//! without a flush. In two meetings the primary writes the call once, so the
//! takeover copy it met stands down (ADR-0047 D7): it takes a copy that
//! carries a leg's dialling INVITE, or its final, the other node took while
//! this node was not routable or read dead, whose client transaction it takes
//! over; and it keeps its record over a copy that sent a keepalive probe past
//! it, one write per copy that did.

use std::sync::Arc;

use call::helpers::{
    lifecycle_behind, sent_past, settled_in, with_later_answer_deadlines, with_own_running,
    LegsById,
};
use call::{Call, CallModelState};

use super::super::materialise::{answered_invite_seeds, dialled_invite_seeds, relayed_server_key};
use super::super::placed_seeds;
use super::super::release::{release_call, ReleaseKind};
use super::super::resend;
use super::super::restore_hygiene::{resume_met_ladders, sanitize_restored_timers};
use super::super::stand_down::covers;
use super::super::RouterCtx;
use super::bulk::announce_reclaim;
use super::diverged::{end_diverged, end_over, end_over_an_ending, own_records};
use super::ending::discharge_met_ending;
use super::{format_pb, FlushDirection};
use crate::store::containment::{meet, Met};
use crate::store::{Enveloped, TurnGuard};

/// The other owner's copy `incoming` of the call meets the `live` copy here,
/// one call incarnation, under the per-call lock; `direction` says whose
/// copy it is.
///
/// - A **reverse** copy reaches the call's record. An ending copy that
///   contains the record, or that diverged from it and ranks higher on the
///   lifecycle, ends the call: `Terminated`, it is discharged here
///   ([`discharge_met_ending`]); `Terminating`, its next write is awaited
///   while the copy relays a request only it can answer
///   ([`relays_elsewhere`]). The end of any other `Terminating` copy runs
///   here, from the copy taken whole or, where the two diverged, over the
///   union of both ([`end_over`]): the copy is shed once its transactions
///   clear, ended or not (ADR-0014). Otherwise the copy that contains the other
///   stands: the copy taken whole is the call's new record, its answered
///   INVITEs seeded in the layer ([`answered_invite_seeds`]). A record that stands below the
///   CSeq of a request the copy sent, a keepalive probe (any other request is
///   a compared write), is written once at that CSeq ([`announce_reclaim`]):
///   the copy plays on from a write that had not reached it ([`covers`]).
/// - A **forward** copy is the primary's, reaching a takeover copy. A primary
///   that contains the copy and holds every request record it keeps open
///   stands it down ([`covers`]). A copy never plays on from an ending over
///   what only it can end: an ending primary's copy that leaves this copy a
///   request it relays or holds open, or a callee dialog further along, ends
///   the call over both, this copy's teardown answering its own
///   ([`end_over_an_ending`]). Otherwise a copy the primary's contains,
///   each containing the other included, plays on from the primary's copy
///   taken whole, its own open request records, leg-id space and exempt
///   ledger entries carried into it — a vector is never taken without the
///   body it counts. A CANCEL the primary's copy records on a leg's dialling
///   INVITE the copy sent leaves the primary, which holds that INVITE's
///   client transaction.
///
/// Copies that diverged end the call cleanly from here ([`end_diverged`]).
///
/// Behind a reverse copy the timer service holds every timer of the call that
/// goes on here ([`arm_ledger`]).
pub(in crate::router) async fn meet_live(
    ctx: &Arc<RouterCtx>,
    direction: FlushDirection,
    guard: &TurnGuard,
    live: &Enveloped,
    incoming: Enveloped,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    Box::pin(settle_copies(ctx, direction, guard, live, incoming, now_ms)).await;
    if matches!(direction, FlushDirection::Reverse) {
        arm_ledger(ctx, call_ref).await;
    }
}

/// Arm every timer the ledger of the live `call_ref` holds, each as it stands:
/// the thaw fence lands nothing of a turn the backup wrote the call under, and
/// a timer whose fire such a turn took is on the ledger alone (ADR-0045 item
/// 12). One still armed is replaced by itself; one whose fire is on its way
/// runs once, its entry leaving the ledger with the first fire. A parked call
/// holds none until its arming.
async fn arm_ledger(ctx: &Arc<RouterCtx>, call_ref: &str) {
    if ctx.state.is_parked(call_ref) {
        return;
    }
    let Some(call) = ctx.state.resident(call_ref) else { return };
    ctx.timers.restore(call.timers.clone(), call_ref.to_string(), call.incarnation()).await;
}

/// What [`meet_live`] keeps of the two copies, and what it sends for it.
async fn settle_copies(
    ctx: &Arc<RouterCtx>,
    direction: FlushDirection,
    guard: &TurnGuard,
    live: &Enveloped,
    incoming: Enveloped,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    let incoming_is_primary = matches!(direction, FlushDirection::Forward);
    let met = meet(live.clone(), &incoming, incoming_is_primary);
    let label = match &met {
        Met::Held(_) => "held",
        Met::Incoming(_) => "incoming",
        Met::Diverged => "diverged",
    };
    tracing::debug!(
        node = observe::node(),
        call_ref,
        call_id = %live.call.a_leg.call_id,
        direction = direction.label(),
        met = label,
        state = ?incoming.call.state,
        replica_pb = %format_pb(incoming.topology.as_ref()),
        live_pb = %format_pb(live.topology.as_ref()),
        "copies met"
    );
    let this = &ctx.relay_owner.ordinal;
    let peer = live.topology.as_ref().and_then(|t| t.other_owner(this)).unwrap_or("unknown");
    ctx.meeting_waves.record(peer, label, 1);
    let ending = incoming.call.state != CallModelState::Active;
    if let (FlushDirection::Reverse, true) = (direction, ending) {
        let its_end_is_awaited = incoming.call.state == CallModelState::Terminated
            || relays_elsewhere(&incoming.call, &ctx.relay_owner);
        let the_copy_ends_it = match &met {
            Met::Incoming(_) => its_end_is_awaited,
            Met::Diverged => lifecycle_behind(&live.call, &incoming.call),
            Met::Held(_) => false,
        };
        if the_copy_ends_it {
            let diverged =
                matches!(met, Met::Diverged) && live.call.state == CallModelState::Active;
            if diverged && !its_end_is_awaited {
                ctx.metrics.bump_repl_copies_diverged();
                end_over(ctx, guard, live, &incoming, now_ms).await;
                return;
            }
            if diverged && end_over_an_ending(ctx, guard, live, &incoming, now_ms).await {
                ctx.metrics.bump_repl_copies_diverged();
                return;
            }
            if incoming.call.state == CallModelState::Terminated {
                discharge_met_ending(ctx, guard, &live.call, incoming, now_ms).await;
            }
            return;
        }
    }
    let by = &ctx.relay_owner;
    match met {
        Met::Held(kept) => {
            let reverse = matches!(direction, FlushDirection::Reverse);
            if reverse {
                ctx.metrics.bump_repl_reverse_flush_refused();
            }
            let probed = reverse && sent_past(&live.call, &incoming.call);
            let record = probed.then(|| kept.call.clone());
            keep(ctx, guard, live, kept);
            if let Some(record) = record {
                announce_reclaim(ctx, guard, record);
            }
        }
        Met::Incoming(taken) => match direction {
            FlushDirection::Reverse => take_whole(ctx, guard, live, &incoming, taken, now_ms).await,
            FlushDirection::Forward if covers(&incoming, live, by) => {
                release_call(ctx, guard, ReleaseKind::StandDown).await;
            }
            FlushDirection::Forward => {
                if ending && end_over_an_ending(ctx, guard, live, &incoming, now_ms).await {
                    return;
                }
                play_on(ctx, guard, live, taken, now_ms).await;
            }
        },
        Met::Diverged => {
            end_diverged(ctx, direction, guard, live, incoming, now_ms).await;
        }
    }
}

/// The takeover copy `live` plays on from `taken`, its primary's copy whole,
/// with its own open request records, leg-id space and exempt ledger entries
/// carried in.
async fn play_on(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    live: &Enveloped,
    taken: Enveloped,
    now_ms: i64,
) {
    let Enveloped { call: taken, topology } = taken;
    let taken = own_records(taken, &live.call, &ctx.relay_owner);
    let mut taken = with_own_running(taken, &live.call);
    resync_timers(ctx, guard.call_ref(), &live.call, &mut taken, now_ms).await;
    retire_met_dials(ctx, &live.call, &taken).await;
    ctx.state.update_enveloped(guard, Enveloped::new(taken, topology));
}

/// The live copy stands, `kept` being it with the other copy's exempt fields
/// merged in.
fn keep(ctx: &Arc<RouterCtx>, guard: &TurnGuard, live: &Enveloped, kept: Enveloped) {
    if kept != *live {
        ctx.state.update_enveloped(guard, kept);
    }
}

/// The record takes `taken`, the other owner's copy whole with the live
/// copy's exempt fields merged in. A copy that does not rebuild its caller's
/// INVITE never replaces a live one (ADR-0052 §11): it is counted, and the
/// live copy stands at its own vector — a vector is never taken without the
/// body it counts — with the other's exempt fields. On an armed call the
/// live timer service follows the ledger taken, with the live copy's later
/// answer deadlines ([`with_later_answer_deadlines`]), and every INVITE it holds
/// answered 2xx and awaiting its ACK is seeded in the layer, so a copy of
/// that INVITE draws the 2xx (an identity already held takes it as its
/// final), and every leg's dialling INVITE the other owner sent with no final
/// that the live copy lacks is seeded as a client INVITE
/// ([`dialled_invite_seeds`]): its responses reach this node; a parked call
/// does both when it is armed. A dial whose final the taken copy carries
/// retires this node's client transaction of it ([`retire_met_dials`]), and an
/// in-dialog request it holds settled retires this node's transactions of it
/// ([`retire_settled_requests`]). A
/// taken copy that carries such a dial, or the
/// final of one the live copy awaits, draws one write ([`announce_reclaim`]):
/// the other owner took it as a takeover copy, and stands down on the write;
/// the requests it awaited that the live copy did not are sent again here,
/// the only owner of their answers now (ADR-0047 D7, ADR-0039 decision 5); a
/// parked call's arming sends every request it awaits.
async fn take_whole(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    live: &Enveloped,
    incoming: &Enveloped,
    taken: Enveloped,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    if let Err(err) = crate::router::unrecoverable::record_reads(&taken.call, now_ms) {
        ctx.metrics.bump_unrecoverable_meeting();
        tracing::error!(%call_ref, error = %err, "a met copy does not read: the live copy stays");
        let mut kept = live.clone().merge_exempt(incoming);
        kept.topology.clone_from(&live.topology);
        keep(ctx, guard, live, kept);
        return;
    }
    let Enveloped { call: taken, topology } = taken;
    let mut taken = with_later_answer_deadlines(taken, &live.call);
    // A parked call arms nothing and seeds nothing: its arming restores the
    // ledger and seeds every transaction the record names (ADR-0055 §8).
    let parked = ctx.state.is_parked(call_ref);
    let mut seeds = Vec::new();
    if !parked {
        resync_timers(ctx, call_ref, &live.call, &mut taken, now_ms).await;
        seeds = answered_invite_seeds(&taken);
        seeds.extend(dialled_invite_seeds(&taken, &live.call, &ctx.relay_owner, now_ms));
    }
    let released = takes_a_copys_dial(&live.call, &taken, &ctx.relay_owner);
    ctx.state.update_enveloped(guard, Enveloped::new(taken.clone(), topology));
    retire_met_dials(ctx, &live.call, &taken).await;
    retire_settled_requests(ctx, &live.call, &taken).await;
    if !seeds.is_empty() {
        let _ = placed_seeds::seed(ctx, &taken, seeds).await;
    }
    if released {
        let adopted: Vec<_> =
            taken.awaited.iter().filter(|r| !live.call.awaited.contains(r)).cloned().collect();
        let active = taken.state == CallModelState::Active;
        let notice = (active && !parked && !adopted.is_empty())
            .then(|| resend::notice_of_only(&taken, &adopted));
        announce_reclaim(ctx, guard, taken);
        if let Some(notice) = notice {
            let _ = ctx.reentry_tx.send(notice);
        }
    }
}

/// Retire this node's client transaction of each leg's dialling INVITE whose
/// final `taken`, the other owner's copy, carries and `live` still awaits: the
/// final reached the other owner, so none reaches that transaction here, and
/// left open it would time out on a leg the call holds answered or ended.
async fn retire_met_dials(ctx: &Arc<RouterCtx>, live: &Call, taken: &Call) {
    let answered = |l: &call::Leg| l.outbound_invite().is_some_and(|i| i.final_received.is_some());
    let taken = LegsById::of(taken);
    for leg in live.b_legs.iter().filter(|l| !answered(l)) {
        let met = taken.same_as(leg).is_some_and(answered);
        if let Some(sent) = leg.dialled_sent().filter(|_| met) {
            let _ = ctx.txn.relinquish_client(&sent.branch).await;
        }
    }
}

/// Retire this node's transactions of each in-dialog request `live` awaits a
/// final for and `taken`, the other owner's copy, holds settled
/// ([`settled_in`]): that final reached the other owner, which answered the
/// originator. Left open, the client transaction would time out and end the
/// call, and the server transaction of a relayed re-INVITE would draw a
/// second final at the call's release (RFC 3261 §17.2.1).
async fn retire_settled_requests(ctx: &Arc<RouterCtx>, live: &Call, taken: &Call) {
    for settled in settled_in(taken, live) {
        if let Some(sent) = &settled.sent {
            let _ = ctx.txn.relinquish_client(&sent.branch).await;
        }
        let relayed = Some(settled).filter(|r| r.method == "INVITE").and_then(relayed_server_key);
        if let Some(key) = relayed {
            let _ = ctx.txn.relinquish_server(key).await;
        }
    }
}

/// Whether `taken`, the other owner's copy, carries a leg's dialling INVITE
/// that node sent which `live` lacks, or its final `live` still awaits: the
/// other owner dialled the leg, or took its final, as a takeover copy while
/// this node was not routable or read dead, and this node writes the call
/// once so that copy stands down, the leg's INVITE its own (ADR-0047 D7).
pub(super) fn takes_a_copys_dial(live: &Call, taken: &Call, this: &call::RelayOwner) -> bool {
    let answered = |l: &call::Leg| l.outbound_invite().is_some_and(|i| i.final_received.is_some());
    let live = LegsById::of(live);
    taken.b_legs.iter().any(|leg| {
        let dialled_there = leg.invite.as_ref().is_some_and(|r| r.relayed_by != *this)
            && leg.outbound_invite().is_some();
        let held = live.same_as(leg).filter(|l| l.outbound_invite().is_some());
        dialled_there && held.is_none_or(|held| !answered(held) && answered(leg))
    })
}

/// Whether a worker of another ordinal than `this` relays a request `ending`
/// holds open: that worker alone holds the originator's server transaction,
/// and it answers it, a non-INVITE with the target's own final.
fn relays_elsewhere(ending: &Call, this: &call::RelayOwner) -> bool {
    let theirs = |r: &call::RequestRecord| r.relayed_by.ordinal != this.ordinal && !r.is_own();
    std::iter::once(&ending.a_leg).chain(&ending.b_legs).flat_map(|leg| leg.dialogs.iter()).any(
        |d| d.requests.iter().any(theirs) || call::helpers::invite_relay(d).is_some_and(theirs),
    )
}

/// The live timer service follows the ledger `taken` holds: every entry it
/// no longer carries is cancelled, and every entry it took from the other
/// owner — one the live copy does not hold as it is — is (re)armed in this
/// node's clock frame through the restore-hygiene seam, a ladder going on
/// from where it stands ([`resume_met_ladders`]); `taken` keeps the
/// re-anchored ledger it was armed from.
pub(super) async fn resync_timers(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    live: &Call,
    taken: &mut Call,
    now_ms: i64,
) {
    for stale in live.timers.iter().filter(|t| !taken.timers.iter().any(|f| f.key == t.key)) {
        ctx.timers.cancel(call_ref.to_string(), stale.key.clone()).await;
    }
    let (kept, mut fresh): (Vec<_>, Vec<_>) =
        std::mem::take(&mut taken.timers).into_iter().partition(|t| live.timers.contains(t));
    sanitize_restored_timers(
        &mut fresh,
        call_ref,
        now_ms,
        ctx.config.keepalive_interval_sec.saturating_mul(1000),
        None,
    );
    resume_met_ladders(taken, &mut fresh, now_ms, &ctx.config);
    ctx.timers.restore(fresh.clone(), call_ref.to_string(), taken.incarnation()).await;
    taken.timers = kept.into_iter().chain(fresh).collect();
}
