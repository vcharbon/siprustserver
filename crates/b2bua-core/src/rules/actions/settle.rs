//! The one settle entry (ADR-0055 §2): how a call answers the requests it
//! holds, or owes a final for, as a leg ends or the call is released.
//! [`settle`] is called at these triggers and nowhere else:
//!
//! | trigger | caller | legs | cause |
//! |---|---|---|---|
//! | the termination begins | `begin_termination` | every | [`Cause::TerminationBegins`] |
//! | the caller's INVITE carries its final at termination | `begin_termination` | the caller's | [`Cause::LegEnd`] |
//! | a ringing leg's CANCEL leaves at termination | `begin_termination` | that leg | [`Cause::LegEnd`] |
//! | a rule destroys a leg (`DestroyLeg`) | `destroy_leg` | that leg | [`Cause::LegEnd`] |
//! | a rule CANCELs a ringing leg (`CancelLeg`) | `cancel_leg` | that leg | [`Cause::LegEnd`] |
//! | a rule ends a leg (`TerminateLeg`) | `terminate_leg` | that leg | [`Cause::LegEnd`] |
//! | the call is released at once (`TerminateCall`) | `dispatch` | every | [`Cause::LegEnd`] |
//! | the unanswered caller's 503 leaves, at termination (ADR-0022) or under the possibly-confirmed hold (ADR-0055 §4) | `answer_unanswered_caller` | the caller's | [`Cause::UnansweredCallerEnd`] |
//!
//! A Confirmed leg BYEd at termination is not settled: its relays wait for
//! their real finals. A discharge never settles (ADR-0022 X5): it sends
//! nothing. A service's own answer to one named request (`AnswerHeld`,
//! `RejectPendingReinvite`), a rule's local answer in place of a relay's
//! final (`AnswerRelayOriginator`, through [`answer_relay`]) and the
//! platform's answer at a held request's deadline are not settlements: each
//! answers that request through its own path.

use call::helpers::{find_leg, update_leg, RelayPeer};
use call::{Call, CallModelState, Dialog, DialogId, RequestRecord};
use sip_message::header::{From, HeaderValue};
use sip_message::SipStr;

use crate::effects::HandlerEffects;
use crate::rules::method_table::row_of;

use super::request_record::{answer_received, arm_held_answer};
use super::ActionExecutor;

/// The final a request still held, or a relayed INVITE still pending, draws
/// when its dialog ends (RFC 3261 §15.1.2).
const ENDED: (u16, &str) = (487, "Request Terminated");

/// The legs a settlement covers.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Legs<'a> {
    /// The caller's, then every b-leg's, in the record's order.
    Every,
    /// This leg's alone.
    One(&'a str),
}

/// What a settlement answers.
pub(crate) enum Cause<'e, 'x> {
    /// The call's termination begins: every relayed INVITE still pending is
    /// answered 487 and its target CANCELled (§15.1.2, §9.1) through the
    /// turn's executor, then every request a service held is answered 487.
    /// The relays of other methods wait for their finals.
    TerminationBegins(&'e mut ActionExecutor<'x>),
    /// The legs end: each relayed re-INVITE still pending on their
    /// established dialogs, or sent by them and pending toward another leg,
    /// is answered 487 and its target CANCELled (§15.1.2, §9.1) through the
    /// turn's executor, whether the call ends or goes on; each non-INVITE
    /// relay toward them draws the method table's owed final for its
    /// originator (§8.2.6), each request held on them 487,
    /// and each leaves the record. A late final from the target is never a
    /// second final (§17.2.1). This stack's own requests stay until their
    /// final or their timeout; a relayed INVITE a retired dialog still holds
    /// ends with the leg, unanswered here.
    LegEnd(&'e mut ActionExecutor<'x>),
    /// The unanswered caller's leg ends with this stack's final to her INVITE:
    /// as [`Cause::LegEnd`], but no dialog of hers was established, so no
    /// re-INVITE is relayed toward her and none is answered.
    UnansweredCallerEnd,
}

/// Which records of a leg a settlement answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owes {
    /// The requests held for a service.
    Held,
    /// The held requests and the non-INVITE relays toward the leg; the
    /// relayed INVITEs are answered through the executor.
    AtLegEnd,
}

/// Settle `legs` of `call` for `cause` at `now_ms`, the answers on `fx`.
/// Where a held request left the record, the held-answer timer stands at the
/// earliest deadline still held, unless the call is already terminated.
pub(crate) fn settle(
    call: &mut Call,
    fx: &mut HandlerEffects,
    legs: Legs<'_>,
    cause: Cause<'_, '_>,
    now_ms: i64,
) {
    let ids: Vec<String> = match legs {
        Legs::Every => std::iter::once(&call.a_leg)
            .chain(call.b_legs.iter())
            .map(|l| l.leg_id.clone())
            .collect(),
        Legs::One(id) => vec![id.to_string()],
    };
    let owes = match cause {
        Cause::TerminationBegins(exec) => {
            answer_pending_invites(exec, call, fx, &ids);
            Owes::Held
        }
        Cause::LegEnd(exec) => {
            answer_pending_invites(exec, call, fx, &ids);
            answer_originated_invites(exec, call, fx, &ids);
            Owes::AtLegEnd
        }
        Cause::UnansweredCallerEnd => Owes::AtLegEnd,
    };
    let mut held_left = false;
    for id in &ids {
        held_left |= answer_owed(call, fx, id, owes);
    }
    if held_left && call.state != CallModelState::Terminated {
        arm_held_answer(call, fx, now_ms);
    }
}

/// Answer each relayed re-INVITE still pending on an established dialog of
/// the legs `ids` 487 and CANCEL it toward its target, once: a relay already
/// answered reads `cancelled`.
fn answer_pending_invites(
    exec: &mut ActionExecutor<'_>,
    call: &mut Call,
    fx: &mut HandlerEffects,
    ids: &[String],
) {
    for (leg_id, cseq) in pending_invites(call, ids) {
        exec.reject_pending_reinvite(call, fx, (&leg_id, cseq), ENDED, None);
    }
}

/// Answer each relayed re-INVITE a leg of `ids` sent, still pending toward
/// another leg, 487 and CANCEL it toward its target, once: the target's final
/// is then this stack's to take (`resolve-cancelled-reinvite-response`), a
/// 2xx ACKed (RFC 3261 §13.2.2.4), so the target never repeats it for 64·T1
/// and then ends a dialog the call keeps (§13.3.1.4). The 487 is the sending
/// leg's.
fn answer_originated_invites(
    exec: &mut ActionExecutor<'_>,
    call: &mut Call,
    fx: &mut HandlerEffects,
    ids: &[String],
) {
    for (leg_id, cseq, sender) in originated_invites(call, ids) {
        exec.reject_pending_reinvite(call, fx, (&leg_id, cseq), ENDED, Some(&sender));
    }
}

/// The relayed INVITEs still pending on any dialog, not yet CANCELled, whose
/// originator sent them on a dialog of the legs `ids`: the request's Call-ID
/// is that leg's and its From tag that dialog's peer tag. As `(target leg,
/// outbound CSeq, sending leg)`.
fn originated_invites(call: &Call, ids: &[String]) -> Vec<(String, i64, String)> {
    let sources: Vec<(&str, &str, &str)> = ids
        .iter()
        .filter_map(|id| find_leg(call, id))
        .flat_map(|leg| {
            leg.dialogs
                .iter()
                .map(move |d| (leg.call_id.as_str(), d.peer_tag.as_str(), leg.leg_id.as_str()))
        })
        .collect();
    let sender_of = |p: &RequestRecord| {
        let tag = From::parse(&SipStr::owned(&p.source_from))
            .ok()
            .and_then(|from| from.tag().map(str::to_string))?;
        sources
            .iter()
            .find(|(call_id, peer_tag, _)| *call_id == p.source_call_id && *peer_tag == tag)
            .map(|(_, _, sender)| (*sender).to_string())
    };
    std::iter::once(&call.a_leg)
        .chain(call.b_legs.iter())
        .flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
        .flat_map(|(leg, d)| {
            call::helpers::invite_relay(d).filter(|p| !p.cancelled).and_then(|p| {
                sender_of(p).map(|sender| (leg.leg_id.clone(), p.outbound_cseq, sender))
            })
        })
        .collect()
}

/// The relayed INVITEs still pending on a dialog of the legs `ids`, not yet
/// CANCELled, as `(leg, outbound CSeq)`.
fn pending_invites(call: &Call, ids: &[String]) -> Vec<(String, i64)> {
    ids.iter()
        .filter_map(|id| find_leg(call, id))
        .flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
        .flat_map(|(leg, d)| {
            call::helpers::invite_relay(d)
                .filter(|p| !p.cancelled)
                .map(move |p| (leg.leg_id.clone(), p.outbound_cseq))
        })
        .collect()
}

/// Answer every record of `leg_id` that `owes` selects, the live dialogs'
/// first, then the retired ones', each leaving the record. Returns whether a
/// held request left.
fn answer_owed(call: &mut Call, fx: &mut HandlerEffects, leg_id: &str, owes: Owes) -> bool {
    let Some(leg) = find_leg(call, leg_id) else { return false };
    let owed = |r: &RequestRecord| match owes {
        Owes::Held => r.is_held(),
        Owes::AtLegEnd => (r.is_relay() || r.is_held()) && !r.is_invite(),
    };
    let (retired, live): (Vec<&Dialog>, Vec<&Dialog>) =
        leg.dialogs.iter().partition(|d| d.is_retired());
    let settled: Vec<(DialogId, RequestRecord)> = live
        .iter()
        .chain(&retired)
        .flat_map(|d| d.requests.iter().filter(|r| owed(r)).map(|r| (d.id(), r.clone())))
        .collect();
    update_leg(call, leg_id, |l| {
        for d in l.dialogs.iter_mut() {
            // A leg's end leaves a retired dialog its own records alone.
            let own_only = owes == Owes::AtLegEnd && d.is_retired();
            d.requests.retain(|r| if own_only { r.is_own() } else { !owed(r) });
        }
    });
    for (dialog, record) in &settled {
        if record.is_held() {
            let (status, reason) = ENDED;
            answer_received(call, fx, leg_id, record, status, reason, Vec::new(), None);
        } else {
            let (status, reason) = row_of(&record.method).owed_at_leg_end;
            answer_relay(call, fx, leg_id, dialog, record, status, reason);
        }
    }
    settled.iter().any(|(_, r)| r.is_held())
}

/// The final `status` this stack authors for the originator of `record`, a
/// relay toward `leg_id`'s dialog `dialog`, in place of its target's answer.
pub(super) fn answer_relay(
    call: &Call,
    fx: &mut HandlerEffects,
    leg_id: &str,
    dialog: &DialogId,
    record: &RequestRecord,
    status: u16,
    reason: &str,
) {
    let originator = relay_originator(call, leg_id, dialog);
    answer_received(call, fx, &originator, record, status, reason, Vec::new(), None);
}

/// The leg a relay toward `leg_id`'s dialog `dialog` came from: the one its
/// final would have been relayed to; the caller's where none resolves.
pub(super) fn relay_originator(call: &Call, leg_id: &str, dialog: &DialogId) -> String {
    match call::helpers::resolve_relay_peer(call, leg_id, Some(dialog)) {
        RelayPeer::Leg { leg_id, .. } => leg_id,
        RelayPeer::NoLeg | RelayPeer::Unadopted => call.a_leg.leg_id.clone(),
    }
}

#[cfg(test)]
#[path = "settle_tests.rs"]
mod tests;
