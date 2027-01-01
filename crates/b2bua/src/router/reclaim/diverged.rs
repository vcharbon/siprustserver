//! Two copies of one call that diverged (ADR-0055 §7): each made a compared
//! write the other never read. The node that meets the other copy ends the
//! call cleanly (§4) from the copy ranked higher on the call's lifecycle
//! (`call::helpers::lifecycle_behind`; the primary's on a tie), over the
//! union of both copies' dialogs by their tags (ADR-0041): each dialog at the
//! further of its two states, with that copy's INVITE exchange and the answer
//! it owes (RFC 3264 §4), and at the higher of each of its sequences, so the
//! teardown ACKs and BYEs a 2xx either copy took (RFC 3261 §13.2.2.4, §15) and
//! the BYE goes at the greater CSeq plus one; with every REFER subscription
//! either copy holds, so a NOTIFY reporting one crossing that BYE is answered
//! in its dialog (RFC 3515 §2.4.4, RFC 6665 §4.1.3); the caller answered when either
//! copy answered her; the CDR events of both. The union holds only the
//! request records whose transactions this node holds, so its teardown
//! answers them (RFC 3261 §15.1.2); the other node's teardown answers its
//! own.

use std::collections::HashMap;
use std::sync::Arc;

use b2bua_sdk::model::RuleAction;
use call::helpers::{caller_answered, lifecycle_behind, LegsById};
use call::TerminationCause;
use call::{
    Call, CallModelState, CdrEventType, Dialog, DialogEnd, DialogState, EndingBy, Leg, RelayOwner,
    RequestRecord,
};

use super::super::off_wire;
use super::super::RouterCtx;
use super::meeting::resync_timers;
use super::FlushDirection;
use crate::owners::Owners;
use crate::store::{Enveloped, TurnGuard};

/// The reason the CDR event and the termination of a call ended on two
/// diverged copies carry.
const DIVERGED: &str = "diverged";

/// End the call cleanly from the union of the `live` copy and the other
/// owner's `incoming` one, which diverged; `direction` says whose `incoming`
/// is. A live copy already ending is left to its teardown. The divergence is
/// counted, the union becomes the live copy, its ledger followed by the timer
/// service, and the teardown runs on it as a turn of its own: every confirmed
/// dialog BYEd, a ringing leg CANCELled, an unanswered caller answered.
pub(super) async fn end_diverged(
    ctx: &Arc<RouterCtx>,
    direction: FlushDirection,
    guard: &TurnGuard,
    live: &Enveloped,
    incoming: Enveloped,
    now_ms: i64,
) {
    if live.call.state != CallModelState::Active {
        return;
    }
    ctx.metrics.bump_repl_copies_diverged();
    let incoming_is_primary = matches!(direction, FlushDirection::Forward);
    let incoming_ranks = lifecycle_behind(&live.call, &incoming.call)
        || (!lifecycle_behind(&incoming.call, &live.call) && incoming_is_primary);
    let by = &ctx.relay_owner;
    let union = if incoming_ranks {
        union_of(incoming, &live.call, &live.call, by).merge_exempt(live)
    } else {
        union_of(live.clone(), &incoming.call, &live.call, by).merge_exempt(&incoming)
    };
    end_from(ctx, guard, &live.call, union, now_ms).await;
}

/// The other owner's ending copy `ending`, which diverged from the `live`
/// copy and ranks higher, or is the primary's and contains the takeover copy
/// `live`, ends the call over the union of both: when a
/// callee dialog only this node holds is still up — one `ending` lacks, or
/// holds less far along — or a request only this node relays or holds is
/// still open, this node's teardown ends it and the call discharges once it
/// has; otherwise the ending stands alone.
/// Returns whether a teardown ran here.
pub(super) async fn end_over_an_ending(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    live: &Enveloped,
    ending: &Enveloped,
    now_ms: i64,
) -> bool {
    if !only_here_to_end(&live.call, &ending.call, &ctx.relay_owner) {
        return false;
    }
    end_over(ctx, guard, live, ending, now_ms).await;
    true
}

/// End the call here over the union of the `live` copy and the other owner's
/// ending copy `ending`.
pub(super) async fn end_over(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    live: &Enveloped,
    ending: &Enveloped,
    now_ms: i64,
) {
    let by = &ctx.relay_owner;
    let mut union = union_of(ending.clone(), &live.call, &live.call, by).merge_exempt(live);
    union.call.state = CallModelState::Terminating;
    end_from(ctx, guard, &live.call, union, now_ms).await;
}

/// Install `union` as the live copy and end the call from it.
async fn end_from(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    live: &Call,
    mut union: Enveloped,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    resync_timers(ctx, call_ref, live, &mut union.call, now_ms).await;
    ctx.state.update_enveloped(guard, union.clone());
    let owners = ctx.owners_of(&union);
    end_cleanly(ctx, guard, &union.call, owners, now_ms).await;
}

/// Whether `live` holds what `ending` cannot end: an early or confirmed
/// callee dialog `ending` does not hold as far along (a 2xx only `live`
/// took is ACKed and BYEd here), or a relayed or held request the worker
/// `by` keeps open. A dialled INVITE no dialog answered yet is left
/// to its own transaction (RFC 3261 §9.1: no CANCEL before a provisional).
pub(super) fn only_here_to_end(live: &Call, ending: &Call, by: &RelayOwner) -> bool {
    let up = |d: &Dialog| matches!(d.state, DialogState::Early | DialogState::Confirmed);
    let their_legs = LegsById::of(ending);
    let leg_only_here = live.b_legs.iter().any(|leg| {
        let theirs = their_legs
            .same_as(leg)
            .filter(|l| l.call_id == leg.call_id)
            .map(|l| l.dialogs.indexed());
        let held_there = |d: &Dialog| {
            let there = theirs.as_ref().and_then(|theirs| theirs.same_as(d));
            there.is_some_and(|t| rank(&t.state) >= rank(&d.state))
        };
        leg.dialogs.iter().any(|d| up(d) && !held_there(d))
    });
    let mine = |r: &RequestRecord| r.relayed_by == *by && !r.is_own();
    let open_here = std::iter::once(&live.a_leg).chain(live.b_legs.iter()).any(|leg| {
        leg.dialogs.iter().any(|d| {
            d.requests.iter().any(mine) || call::helpers::invite_relay(d).is_some_and(mine)
        })
    });
    leg_only_here || open_here
}

/// `base`, in its envelope, with every dialog of `other` it lacks, by the leg
/// and the two tags; a dialog both hold at the further of its two states with
/// that copy's INVITE exchange and owed answer, the higher of each sequence,
/// the REFERs either copy sent or took,
/// and the remote target and route set of the copy that read the peer's later request (a
/// target refresh is the peer's request, RFC 3261 §12.2; [`union_dialog`]); a leg only `other`
/// dialled; a leg's own tag where `base` holds none; the caller answered, under
/// `other`'s own tag, when `other` answered her; and every early dialog of a
/// leg whose INVITE took a final ended by it. A leg id names one leg in both
/// copies acting at once, which mint from distinct leg-id spaces
/// (`call::LegSpace`); a leg id minted twice across a lost write
/// (`call::helpers::same_leg` false) keeps `base`'s leg only. The request records of the union are those of `live`
/// the worker `by` made: this node's teardown answers its own transactions,
/// the other node's teardown its own.
pub(super) fn union_of(base: Enveloped, other: &Call, live: &Call, by: &RelayOwner) -> Enveloped {
    let Enveloped { call: mut base, topology } = base;
    union_leg(&mut base.a_leg, &other.a_leg);
    let held: HashMap<String, usize> =
        base.b_legs.iter().enumerate().map(|(at, l)| (l.leg_id.clone(), at)).collect();
    for theirs in &other.b_legs {
        match held.get(&theirs.leg_id).and_then(|at| base.b_legs.get_mut(*at)) {
            Some(ours) => union_leg(ours, theirs),
            None => base.b_legs.push(theirs.clone()),
        }
    }
    if caller_answered(other) && !caller_answered(&base) {
        *base.a_leg.invite_final_sent_mut() = other.a_leg.invite_final_sent();
        base.a_leg.own_tag.clone_from(&other.a_leg.own_tag);
    }
    // A leg's INVITE final ends every early dialog of that INVITE (RFC 3261
    // §12.1, §13.2.2.4), the other copy's included.
    for leg in std::iter::once(&mut base.a_leg).chain(base.b_legs.iter_mut()) {
        match leg.invite_final() {
            Some(status) if status >= 300 => call::helpers::reject_early_dialogs(leg, status),
            Some(_) => call::helpers::retire_early_dialogs(leg),
            None => {}
        }
    }
    Enveloped::new(own_records(base, live, by), topology)
}

/// `call` with, on each dialog, the open request records of the same dialog
/// of `live` the worker `by` made and no other: an INVITE relay another
/// worker made is left to it, its round not noted ended, and the dialog holds
/// again the INVITE before it, from the newest earlier ACK that relay kept,
/// with the older ones, so a copy of any of their 2xx still draws its ACK
/// here (RFC 3261 §13.2.2.4).
pub(super) fn own_records(mut call: Call, live: &Call, by: &RelayOwner) -> Call {
    let mine = |r: &RequestRecord| r.relayed_by == *by;
    let live = LegsById::of(live);
    let legs = std::iter::once(&mut call.a_leg).chain(call.b_legs.iter_mut());
    for leg in legs {
        let theirs =
            live.same_as(leg).filter(|l| l.call_id == leg.call_id).map(|l| l.dialogs.indexed());
        for d in leg.dialogs.iter_mut() {
            let held = theirs.as_ref().and_then(|theirs| theirs.same_as(d));
            d.requests = held
                .map(|h| h.requests.iter().filter(|r| mine(r)).cloned().collect())
                .unwrap_or_default();
            let relay = held.and_then(call::helpers::invite_relay).filter(|r| mine(r));
            if let Some(relay) = relay {
                d.sent_invite = Some(relay.clone());
            } else if call::helpers::invite_relay(d).is_some_and(|r| !mine(r)) {
                call::helpers::leave_invite_relay(d);
            }
        }
    }
    call
}

pub(super) fn union_leg(ours: &mut Leg, theirs: &Leg) {
    if !call::helpers::same_leg(ours, theirs) {
        return;
    }
    if ours.own_tag.is_none() {
        ours.own_tag.clone_from(&theirs.own_tag);
    }
    ours.dialogs.unite(&theirs.dialogs, union_dialog);
}

/// `ours`, a dialog both copies hold, with `theirs` folded in: the further of
/// the two states with that copy's INVITE exchange and owed answer; the route
/// set of the copy that read the peer's later request; the remote target and
/// pending refreshes of the copy that read it, or, at the same peer sequence,
/// of the copy further along its target revisions (a refresh settled or taken
/// moves no sequence); the higher of each sequence; the REFERs either copy
/// sent or took ([`call::helpers::union_refers`]).
pub(super) fn union_dialog(ours: &mut Dialog, theirs: &Dialog) {
    call::helpers::union_refers(ours, theirs);
    if rank(&theirs.state) > rank(&ours.state) {
        ours.state = theirs.state.clone();
        ours.sent_invite.clone_from(&theirs.sent_invite);
        ours.owed_answer.clone_from(&theirs.owed_answer);
    }
    if theirs.peer_cseq > ours.peer_cseq {
        ours.route_set = theirs.route_set.clone();
    }
    if (theirs.peer_cseq, theirs.target_revision) > (ours.peer_cseq, ours.target_revision) {
        ours.remote_target = theirs.remote_target.clone();
        ours.pending_targets = theirs.pending_targets.clone();
        ours.target_revision = theirs.target_revision;
    }
    ours.our_cseq = ours.our_cseq.max(theirs.our_cseq);
    ours.peer_cseq = ours.peer_cseq.max(theirs.peer_cseq);
}

/// How far along its life a dialog stands: early; ended while early (let go,
/// CANCELled, refused), which a 2xx still overrides (RFC 3261 §9.2, §13.2.2.4);
/// confirmed; its BYE sent; ended after a BYE.
fn rank(state: &DialogState) -> u8 {
    match state {
        DialogState::Early => 0,
        DialogState::Retired
        | DialogState::Ending(EndingBy::Cancel)
        | DialogState::Ended(DialogEnd::Rejected(_)) => 1,
        DialogState::Confirmed => 2,
        DialogState::Ending(EndingBy::Bye) => 3,
        DialogState::Ended(_) => 4,
    }
}

/// The teardown of `call` as a turn of its own: the closing CDR event and the
/// termination, off the wire ([`off_wire::Ending::Actions`]), the caller
/// answered if she still waits on this node.
async fn end_cleanly(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    call: &Call,
    owners: Owners,
    now_ms: i64,
) {
    let list = vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Bye,
            leg_id: call.a_leg.leg_id.clone(),
            status_code: None,
            reason: Some(DIVERGED.into()),
        },
        RuleAction::BeginTermination {
            reason: Some(DIVERGED.into()),
            cause: TerminationCause::Supervisor,
            by_leg: None,
        },
    ];
    let actions = off_wire::Actions { topic: DIVERGED, list, owners };
    let ending = off_wire::Ending::Actions { before: call, actions };
    let label = &"the clean end of two diverged copies";
    off_wire::end(ctx, guard, ending, off_wire::Caller::Answer, now_ms, label).await;
}
