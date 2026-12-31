//! The in-dialog requests two copies of one call carry: the dialog sequences
//! they reached, the request records they hold, and the REFERs each sent or
//! took. On one copy a dialog's own sequence
//! (the last CSeq this side sent) and its remote sequence (the last the peer
//! sent) only rise (RFC 3261 §12.2.1.1, §12.2.2), and every request either
//! copy relays or takes moves one of them; the next request either copy sends
//! on a dialog continues from the higher of the two.

use std::collections::BTreeMap;

use crate::model::{Call, Dialog, Leg, RelayOwner, RequestRecord, Subscribed};

use super::invite_records::{invite_awaits_final, invite_image, invite_relay};
use super::leg::{every_leg, LegsById};

/// Does `held` — a record, or none — hold every request record the worker
/// `by` keeps open in `other`, a retired dialog's included? A
/// final follows the Via to the node that sent the request (RFC 3261
/// §18.2.2): only `by` sees the final of a relay or an own request it sent,
/// and only `by` holds the server transaction of a request it holds for a
/// later final; a record that lacks it settles none of these. A record
/// another worker made — another ordinal, or a former boot of `by`'s —
/// returns to that worker.
///
/// A keepalive probe's final is owed to no one: the probe keeps nothing open
/// against no record, nor against one lacking its dialog. A record with that
/// dialog holds the probe once the final is a stray there, no evidence of a
/// lost request (ADR-0055 §4): its sequence reached the probe's CSeq, and it
/// holds no other request at it.
///
/// Any other non-INVITE record is held as the same record on the same dialog: its
/// origin, the CSeq it went out with, the method, and the CSeq and Call-ID of
/// the request it received. An INVITE relay awaiting its final is held by the
/// same dialog's last INVITE when it is the same transaction or a later one;
/// an INVITE whose 2xx is taken awaits no final (its ACK follows the route
/// set, not the node).
pub fn holds_records_of(held: Option<&Call>, other: &Call, by: &RelayOwner) -> bool {
    let held_legs = held.map(LegsById::of);
    every_leg(other).all(|other_leg| {
        let held_leg = held_legs.as_ref().and_then(|held| held.same_as(other_leg));
        let held_dialogs = held_leg.map(|l| l.dialogs.indexed());
        other_leg.dialogs.iter().all(|o| {
            let ours = held_dialogs.as_ref().and_then(|held| held.same_as(o));
            let holds = |p: &RequestRecord| match p.is_keepalive() {
                true => ours.is_none_or(|d| strays_final_of(d, p)),
                false => ours.is_some_and(|d| d.requests.iter().any(|h| same_record(h, p))),
            };
            let records = o
                .requests
                .iter()
                .filter(|p| p.method != "INVITE" && p.relayed_by == *by)
                .all(holds);
            records && holds_invite_relay(held_leg.zip(ours), other_leg, o, by)
        })
    })
}

/// Whether the final of `probe`, a keepalive probe the other copy sent on the
/// same dialog, matches neither trigger 1 nor 2 of ADR-0055 §4 on `held`; the
/// next request `held` sends then goes above the probe's CSeq.
fn strays_final_of(held: &Dialog, probe: &RequestRecord) -> bool {
    let other =
        |r: &RequestRecord| r.outbound_cseq == probe.outbound_cseq && r.branch() != probe.branch();
    held.our_cseq >= probe.outbound_cseq
        && !held.requests.iter().chain(&held.sent_invite).any(other)
}

/// Whether `ours` — the same dialog in the other record, on its leg — holds
/// the INVITE relay `by` made that `theirs`, a dialog of `their_leg`, holds
/// awaiting its final: the same transaction, or a later INVITE.
fn holds_invite_relay(
    ours: Option<(&Leg, &Dialog)>,
    their_leg: &Leg,
    theirs: &Dialog,
    by: &RelayOwner,
) -> bool {
    let Some(relay) = invite_relay(theirs).filter(|r| r.relayed_by == *by) else {
        return true;
    };
    let Some(branch) = invite_image(their_leg, relay).map(|s| s.branch.as_str()) else {
        return true;
    };
    let held = ours.and_then(|(leg, d)| {
        let record = d.sent_invite.as_ref()?;
        Some((invite_image(leg, record)?.branch.as_str(), record.outbound_cseq))
    });
    held.is_some_and(|(b, cseq)| b == branch || cseq > relay.outbound_cseq)
}

/// The requests `live` sent on a dialog and awaits a final for that `other`,
/// the other owner's copy of the call, holds settled on that dialog: a
/// non-INVITE it holds no record of, a re-INVITE it holds answered, closed or
/// replaced. A leg's dialling INVITE is none of them, nor is a request on a
/// dialog `other` lacks.
pub fn settled_in<'a>(other: &Call, live: &'a Call) -> Vec<&'a RequestRecord> {
    let mut settled = Vec::new();
    let their_legs = LegsById::of(other);
    for leg in every_leg(live) {
        let Some(their_leg) = their_legs.same_as(leg) else { continue };
        let their_dialogs = their_leg.dialogs.indexed();
        for d in leg.dialogs.iter() {
            let Some(theirs) = their_dialogs.same_as(d) else { continue };
            let open = |r: &RequestRecord| theirs.requests.iter().any(|t| same_record(t, r));
            let sent = |r: &RequestRecord| r.method != "INVITE" && r.sent.is_some();
            settled.extend(d.requests.iter().filter(|r| sent(r) && !open(r)));
            settled.extend(awaited_reinvite(d).filter(|r| {
                awaited_reinvite(theirs).is_none_or(|t| t.outbound_cseq != r.outbound_cseq)
            }));
        }
    }
    settled
}

/// The re-INVITE `d` last sent, while it awaits its final.
fn awaited_reinvite(d: &Dialog) -> Option<&RequestRecord> {
    d.sent_invite.as_ref().filter(|r| r.sent.is_some() && invite_awaits_final(d))
}

fn same_record(a: &RequestRecord, b: &RequestRecord) -> bool {
    a.origin == b.origin
        && a.outbound_cseq == b.outbound_cseq
        && a.inbound_cseq == b.inbound_cseq
        && a.method == b.method
        && a.source_call_id == b.source_call_id
}

/// `held` with, on every dialog both hold, the higher of the two own
/// sequences and of the two remote sequences, and nothing else of
/// `incoming`.
pub fn raise_sequences(mut held: Call, incoming: &Call) -> Call {
    let incoming = LegsById::of(incoming);
    raise_leg(&mut held.a_leg, &incoming);
    for leg in held.b_legs.iter_mut() {
        raise_leg(leg, &incoming);
    }
    held
}

/// Whether `other` sent a request on a dialog both hold past the last one
/// `held` counts there: `held`'s own sequence rises in [`raise_sequences`].
pub fn sent_past(held: &Call, other: &Call) -> bool {
    let held = LegsById::of(held);
    every_leg(other).any(|leg| {
        let Some(ours) = held.same_as(leg) else { return false };
        let ours = ours.dialogs.indexed();
        leg.dialogs.iter().any(|d| ours.same_as(d).is_some_and(|o| d.our_cseq > o.our_cseq))
    })
}

fn raise_leg(leg: &mut Leg, incoming: &LegsById<'_>) {
    let Some(theirs) = incoming.same_as(leg) else { return };
    let theirs = theirs.dialogs.indexed();
    for d in leg.dialogs.iter_mut() {
        if let Some(t) = theirs.same_as(d) {
            d.our_cseq = d.our_cseq.max(t.our_cseq);
            d.peer_cseq = d.peer_cseq.max(t.peer_cseq);
        }
    }
}

/// `ending` with every dialog `held` holds and `ending` lacks, on the leg both
/// hold, kept as `held` holds it, and with the REFERs of `held` folded into
/// every dialog both hold ([`union_refers`]): a record that ends the call
/// names every dialog either copy opened (ADR-0055 §7) and every REFER either
/// copy sent or took on it.
pub fn keep_dialogs(mut ending: Call, held: &Call) -> Call {
    let held = LegsById::of(held);
    let keep = |leg: &mut Leg| {
        let Some(mine) = held.same_as(leg) else { return };
        leg.dialogs.unite(&mine.dialogs, union_refers);
    };
    keep(&mut ending.a_leg);
    ending.b_legs.iter_mut().for_each(keep);
    ending
}

/// `ours` with the REFERs of `theirs`, the same dialog in the other copy,
/// folded in: every implicit subscription either copy is the subscriber of,
/// one per REFER CSeq, in the order the REFERs left, so a NOTIFY naming no
/// `id` reports the first (RFC 3515 §2.4.4, §2.4.6); ended where either copy
/// ended it (RFC 6665 §4.1.3); and the lower of the two peer first REFERs.
pub fn union_refers(ours: &mut Dialog, theirs: &Dialog) {
    if !theirs.subscribed.is_empty() {
        let mut by_refer = BTreeMap::new();
        for s in ours.subscribed.iter().chain(&theirs.subscribed) {
            by_refer
                .entry(s.refer_cseq)
                .and_modify(|kept: &mut Subscribed| kept.ended |= s.ended)
                .or_insert(*s);
        }
        ours.subscribed = by_refer.into_values().collect();
    }
    ours.peer_first_refer = match (ours.peer_first_refer, theirs.peer_first_refer) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
}
