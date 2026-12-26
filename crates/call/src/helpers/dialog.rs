//! Dialog-level helpers: CSeq bookkeeping, INVITE glare and the per-dialog
//! SDP cache. The request records a dialog holds are
//! [`super::request_records`]' and [`super::invite_records`]'.

use std::fmt;

use crate::model::{Call, Dialog, DialogId, Leg, RequestRecord};

use super::invite_records::{
    invite_awaits_final, invite_relay, relayed_invite_pending, sent_exchange,
};
use super::leg::find_leg;
use super::lens::{update_dialog, update_leg};
use super::peering::relay_peer_dialog;
use super::services::own_reinvite_parked;

// ── CSeq ────────────────────────────────────────────────────────────────────

/// Advance a dialog's own CSeq to its [`Dialog::next_cseq`], the number of
/// the request this side just sent in it (CSeq is dialog-scoped —
/// §12.2.1.1). Each dialog (including each forked early dialog) owns an
/// independent sequence, so a sibling fork's CSeq never constrains this one.
pub fn bump_our_cseq(call: &mut Call, leg_id: &str, id: &DialogId) {
    update_dialog(call, leg_id, id, |d| d.our_cseq = d.next_cseq())
}

/// Note a request the peer sent in dialog `id` as in order: its CSeq becomes
/// the dialog's remote sequence number unless that already stands higher
/// (RFC 3261 §12.2.2). The one writer of `peer_cseq` past the dialog's
/// creation.
pub fn advance_peer_cseq(call: &mut Call, leg_id: &str, id: &DialogId, cseq: i64) {
    update_dialog(call, leg_id, id, |d| {
        d.peer_cseq = Some(d.peer_cseq.map_or(cseq, |c| c.max(cseq)))
    })
}

/// Note a REFER the peer sent in dialog `id` as in order: the first one's
/// CSeq becomes the dialog's [`Dialog::peer_first_refer`] and stays.
pub fn note_peer_refer(call: &mut Call, leg_id: &str, id: &DialogId, cseq: i64) {
    update_dialog(call, leg_id, id, |d| {
        d.peer_first_refer.get_or_insert(cseq);
    })
}

// ── INVITE glare ────────────────────────────────────────────────────────────

/// Whether an INVITE transaction is still open on this dialog (RFC 3261
/// §14.1): an INVITE this side sent on the dialog, relayed or its own,
/// awaiting its final (rule 1; [`invite_awaits_final`]: one ended at Timer B
/// does not), or a 2xx un-ACKed on either face — one this side
/// sent (a re-INVITE's or the call's own answer) or one taken here whose ACK
/// has not left yet (rule 2; RFC 6026 names the interval *Accepted*), or an
/// own re-INVITE its target refused for now, waiting for its retry
/// ([`Dialog::retry_waits`]). While any holds, a new INVITE on the dialog is
/// glare and is refused, 491 or 500 by which INVITE is open (RFC 3261 §14.2).
/// A non-2xx final closes a re-INVITE
/// ([`super::close_rejected_invite_round`]); on a leg holding no confirmed
/// dialog the dialling INVITE stays, and its early dialogs end.
pub fn invite_transaction_open(dialog: &Dialog) -> bool {
    invite_awaits_final(dialog)
        || dialog.answered_invite.is_some()
        || sent_exchange(dialog).is_some_and(|x| x.awaited_ack_cseq.is_some())
        || dialog.retry_waits.is_some()
}

/// What holds an INVITE transaction in progress on a dialog (RFC 3261 §14.1),
/// as [`invite_in_progress`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteInProgress {
    /// An INVITE this side sent on the dialog, relayed or its own, numbered
    /// `cseq`, with no 2xx taken and not ended at Timer B: it awaits its
    /// final, or the ACK of its 2xx is not composed yet. `author` names the
    /// rule that sent an own one.
    Sent { cseq: i64, author: Option<String> },
    /// A 2xx this side took to its INVITE numbered `cseq`, whose ACK has not
    /// left.
    TakenUnacknowledged { cseq: i64 },
    /// A 2xx this side sent to the peer's INVITE numbered `cseq`, awaiting its
    /// ACK.
    AnsweredUnacknowledged { cseq: i64 },
    /// An INVITE the peer sent on the dialog that this side has sent no final
    /// to.
    PeerUnanswered,
    /// This side's own re-INVITE numbered `cseq`, refused for now by its
    /// target, waits for its retry ([`Dialog::retry_waits`]).
    RetryWaits { cseq: i64 },
}

impl fmt::Display for InviteInProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InviteInProgress::Sent { cseq, author: Some(rule) } => {
                write!(f, "INVITE CSeq {cseq} sent by rule '{rule}' awaits its final or its ACK")
            }
            InviteInProgress::Sent { cseq, author: None } => {
                write!(f, "INVITE CSeq {cseq} sent awaits its final or its ACK")
            }
            InviteInProgress::TakenUnacknowledged { cseq } => {
                write!(f, "2xx to INVITE CSeq {cseq} taken, its ACK not sent")
            }
            InviteInProgress::AnsweredUnacknowledged { cseq } => {
                write!(f, "2xx to the peer's INVITE CSeq {cseq} sent, its ACK not received")
            }
            InviteInProgress::PeerUnanswered => write!(f, "the peer's INVITE has no final"),
            InviteInProgress::RetryWaits { cseq } => {
                write!(f, "own re-INVITE CSeq {cseq} refused for now waits for its retry")
            }
        }
    }
}

/// What holds an INVITE transaction in progress on `leg_id`'s dialog `id`,
/// in either direction (RFC 3261 §14.1): one open on the dialog
/// ([`invite_transaction_open`]), else the peer's INVITE this side has sent
/// no final to ([`sender_invite_unanswered`]). `None`: this side may initiate
/// an INVITE on the dialog, once no refusal of the peer's INVITE awaits its
/// ACK there ([`refusal_unacknowledged`]).
pub fn invite_in_progress(call: &Call, leg_id: &str, id: &DialogId) -> Option<InviteInProgress> {
    let d = named_dialog(call, leg_id, Some(id))?;
    if let Some(waiting) = d.retry_waits.as_ref() {
        return Some(InviteInProgress::RetryWaits { cseq: waiting.outbound_cseq });
    }
    if let Some(sent) = d.sent_invite.as_ref() {
        if invite_awaits_final(d) {
            return Some(InviteInProgress::Sent {
                cseq: sent.outbound_cseq,
                author: sent.author.clone(),
            });
        }
        if sent_exchange(d).is_some_and(|x| x.awaited_ack_cseq.is_some()) {
            return Some(InviteInProgress::TakenUnacknowledged { cseq: sent.outbound_cseq });
        }
    }
    if let Some(answered) = d.answered_invite.as_ref() {
        return Some(InviteInProgress::AnsweredUnacknowledged { cseq: answered.inbound_cseq });
    }
    sender_invite_unanswered(call, leg_id, Some(id)).then_some(InviteInProgress::PeerUnanswered)
}

/// The CSeq of the peer's INVITE on `leg_id`'s dialog `id` that this side
/// refused with a final of 300 or more and whose ACK has not arrived
/// ([`Dialog::refused_invite`]): its server transaction is not Confirmed,
/// so this side's own INVITE there waits (RFC 3261 §14.1 rule 2). A service
/// that parks its re-INVITE reads it beside [`invite_in_progress`]; it holds
/// nothing of the peer's next INVITE.
pub fn refusal_unacknowledged(call: &Call, leg_id: &str, id: &DialogId) -> Option<i64> {
    named_dialog(call, leg_id, Some(id))?.refused_invite.map(|r| r.cseq)
}

/// Whether an INVITE from `source_leg_id`'s peer, on its dialog `source`,
/// meets glare (RFC 3261 §14.1): an INVITE transaction still open
/// ([`invite_transaction_open`]) on that dialog or on the dialog its relay
/// would be regenerated on ([`relay_peer_dialog`]), or the dialog-creating
/// INVITE of either leg still without a final: the sender's own, or the relay
/// target's, whose early dialog the relay would ride. An offer this side made
/// in an UPDATE or a PRACK, still unanswered, holds a dialog as well (RFC 3264
/// §4): on the sender's, relayed or its own ([`request_offer_unanswered`]); on
/// the relay target's, any but the sender's ([`other_offer_unanswered`]), or its
/// own re-INVITE that waits to leave there ([`own_reinvite_parked`]).
pub fn invite_glare(call: &Call, source_leg_id: &str, source: Option<&DialogId>) -> bool {
    let named = named_dialog(call, source_leg_id, source);
    named.is_some_and(|d| invite_transaction_open(d) || request_offer_unanswered(d))
        || (named.is_some() && source_initial_invite_unanswered(call, source_leg_id))
        || relay_peer_dialog(call, source_leg_id, source).is_some_and(|(leg, d)| {
            invite_transaction_open(d)
                || initial_invite_unanswered(call, leg)
                || other_offer_unanswered(call, source_leg_id, source, d)
                || own_reinvite_parked(call, &leg.leg_id)
        })
}

/// Whether `leg` is the originator's leg and the dialog-creating INVITE this
/// stack received on it has no final sent yet: an INVITE on one of its early
/// dialogs is a second INVITE before the first's final (RFC 3261 §14.2,
/// first clause).
fn initial_invite_unanswered(call: &Call, leg: &Leg) -> bool {
    leg.leg_id == call.a_leg.leg_id && leg.invite_final_sent().is_none()
}

/// [`initial_invite_unanswered`] for the leg named `leg_id`.
fn source_initial_invite_unanswered(call: &Call, leg_id: &str) -> bool {
    find_leg(call, leg_id).is_some_and(|leg| initial_invite_unanswered(call, leg))
}

/// The dialog of `leg_id` that `id` names.
fn named_dialog<'a>(call: &'a Call, leg_id: &str, id: Option<&DialogId>) -> Option<&'a Dialog> {
    named_dialog_of(call, leg_id, id).map(|(_, d)| d)
}

/// [`named_dialog`], with its leg.
fn named_dialog_of<'a>(
    call: &'a Call,
    leg_id: &str,
    id: Option<&DialogId>,
) -> Option<(&'a Leg, &'a Dialog)> {
    let (id, leg) = (id?, find_leg(call, leg_id)?);
    leg.dialogs.by_tags(&id.our_tag, &id.peer_tag).map(|d| (leg, d))
}

/// Every dialog of every leg of `call`.
fn every_dialog(call: &Call) -> impl Iterator<Item = &Dialog> {
    std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|leg| leg.dialogs.iter())
}

/// Whether `source_leg_id`'s peer, sending an INVITE on its dialog `source`,
/// has an earlier INVITE of its own on the dialog that this side has sent no final
/// to (RFC 3261 §14.2, first clause): its relay, on whatever dialog of the
/// call, awaits a final and was not CANCELled, or the dialog is an early one
/// of its dialog-creating INVITE, still without a final.
pub fn sender_invite_unanswered(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
) -> bool {
    let Some((leg, sender)) = named_dialog_of(call, source_leg_id, source) else { return false };
    initial_invite_unanswered(call, leg)
        || every_dialog(call)
            .filter(|d| relayed_invite_pending(d))
            .filter_map(invite_relay)
            .any(|relay| relay.sent_on(leg, sender))
}

/// Whether `source_leg_id`'s peer has an earlier INVITE of its own whose 2xx
/// this side sent and still awaits the ACK for, on its dialog `source`
/// (RFC 6026 *Accepted*).
pub fn sender_invite_unacknowledged(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
) -> bool {
    named_dialog(call, source_leg_id, source).is_some_and(|d| d.answered_invite.is_some())
}

/// Whether an UPDATE that `source_leg_id`'s peer sent is still awaiting its
/// final (RFC 3311 §5.2): it sent it on its dialog `source`, and the relay
/// is recorded on whatever dialog of the call it went to.
pub fn peer_update_pending(call: &Call, source_leg_id: &str, source: Option<&DialogId>) -> bool {
    named_dialog_of(call, source_leg_id, source).is_some_and(|(leg, sender)| {
        every_dialog(call)
            .flat_map(|d| &d.requests)
            .any(|p| p.method == "UPDATE" && p.sent_on(leg, sender))
    })
}

/// The relayed UPDATE offers awaiting their final on `leg_id`'s dialog `id`,
/// each with the leg that owes that final: an offer the dialog's peer sent on
/// it, relayed to another leg, and one another leg sent, relayed onto it.
/// Until then no other offer leaves on the dialog, in either direction (RFC
/// 3264 §4, RFC 3311 §5.2). An UPDATE with no description offers nothing.
pub fn relayed_update_offers<'a>(
    call: &'a Call,
    leg_id: &str,
    id: &DialogId,
) -> Vec<(&'a Leg, &'a RequestRecord)> {
    let Some((leg, dialog)) = named_dialog_of(call, leg_id, Some(id)) else { return Vec::new() };
    let hers = std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|holder| {
        let records = holder.dialogs.iter().flat_map(|d| &d.requests);
        records.filter(|r| r.sent_on(leg, dialog)).map(move |r| (holder, r))
    });
    let onto = dialog.requests.iter().filter(|r| r.is_relay()).map(|r| (leg, r));
    hers.chain(onto).filter(|(_, r)| r.method == "UPDATE" && r.offered).collect()
}

/// Whether a request this side sent within `source_leg_id`'s dialog `source`,
/// relayed or its own, awaits its final: the dialog holds a request of the
/// UAS's pending, which a 491 to its peer's request names (RFC 3261
/// §21.4.27). The dialog-creating INVITE an early dialog awaits precedes the
/// dialog and is not one.
pub fn sent_request_pending(call: &Call, source_leg_id: &str, source: Option<&DialogId>) -> bool {
    named_dialog(call, source_leg_id, source).is_some_and(|d| {
        (d.is_confirmed() && invite_awaits_final(d))
            || d.requests.iter().any(RequestRecord::is_sent)
    })
}

/// Whether an UPDATE or a PRACK this side sent on `dialog`, relayed or its
/// own, carried an offer and awaits its final: an offer of this side's that
/// the peer has not answered (RFC 3311 §5.2).
pub fn request_offer_unanswered(dialog: &Dialog) -> bool {
    unanswered_request_offers(dialog).next().is_some()
}

/// [`request_offer_unanswered`] on `target`, the dialog a request that
/// `source_leg_id`'s peer sends on its dialog `source` would be relayed onto,
/// for any offer but that peer's: this stack's own, or one relayed there for
/// another party. Where `source` names no dialog, this stack's own alone.
pub fn other_offer_unanswered(
    call: &Call,
    source_leg_id: &str,
    source: Option<&DialogId>,
    target: &Dialog,
) -> bool {
    let sender = named_dialog_of(call, source_leg_id, source);
    unanswered_request_offers(target)
        .any(|r| r.is_own() || sender.is_some_and(|(leg, d)| !r.sent_on(leg, d)))
}

/// The UPDATEs and PRACKs this side sent on `dialog` that carried an offer
/// and await their finals; another method's description offers nothing
/// (RFC 3264 §4).
fn unanswered_request_offers(dialog: &Dialog) -> impl Iterator<Item = &RequestRecord> {
    dialog
        .requests
        .iter()
        .filter(|r| r.is_sent() && r.offered && matches!(r.method.as_str(), "UPDATE" | "PRACK"))
}

// ── Per-dialog SDP cache ────────────────────────────────────────────────────

/// Cache an SDP body on the callee dialog of `leg_id` whose peer tag is
/// `b_tag`, and on no other: under downstream forking each early dialog
/// carries its own answer (RFC 3264 §4). A miss is a no-op — the executor
/// ensures the dialog exists before caching.
pub fn cache_sdp_on_leg_dialog(call: &mut Call, leg_id: &str, b_tag: &str, body: Vec<u8>) {
    update_leg(call, leg_id, |leg| {
        if let Some(d) = super::leg::callee_dialog_mut(leg, b_tag) {
            d.cached_sdp = Some(body);
        }
    })
}

/// The SDP cached on the callee dialog of `leg_id` whose peer tag is `b_tag`
/// — never another fork's.
pub fn cached_sdp_for_leg_dialog<'a>(
    call: &'a Call,
    leg_id: &str,
    b_tag: &str,
) -> Option<&'a [u8]> {
    let leg = find_leg(call, leg_id)?;
    super::leg::callee_dialog(leg, b_tag)?.cached_sdp.as_deref()
}
