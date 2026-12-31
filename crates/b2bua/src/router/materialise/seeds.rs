//! The seeds a materialised call hands the transaction layer: one transaction
//! per request record the call holds, read off the `Call` alone through one
//! path, whatever its method (ADR-0055 §2). Pure — the layer takes typed seeds
//! and never learns the record (ADR-0014).
//!
//! In flight, on the record's own terms:
//! - a **client INVITE** this stack sent: a leg's dialling INVITE while it has
//!   no final, its CANCEL sent or not, and, at a dead hop, until its Timer B
//!   (RFC 3261 §17.1.1.2). Each carries what is left of the bound its first
//!   copy started, 0 where it ended with no node serving the call. Once the
//!   leg holds a final, the copy of that INVITE an early dialog of another
//!   fork holds is never sent again: a later 2xx of that fork reaches the core
//!   as a straggler (RFC 3261 §13.2.2.4), and a non-2xx ends the early dialogs
//!   (§13.2.2.3). And any
//!   other INVITE a dialog last sent while no 2xx was taken for it — a non-2xx
//!   closes a re-INVITE's record: such a round awaits a final only the dead
//!   node's Via can carry. A relay settled for its originator ahead of its
//!   target's final is one until 64·T1 past its first copy, its CANCEL held on
//!   it.
//! - a **server INVITE** this stack admitted: the a-leg's dialog-creating
//!   INVITE while it has no final, rebuilt whole so a CANCEL draws its 487
//!   under the To-tag the caller's early dialog holds, carrying the latest
//!   non-reliable provisional the record holds as sent on it, which a takeover
//!   sends once at the seed — the record may be ahead of the wire — and every relayed
//!   INVITE still pending on a dialog, rebuilt from its record and keyed by
//!   the originator's top Via, so its retransmission is absorbed, a CANCEL
//!   draws 200 + 487 and a release answers it. A relay already settled has no
//!   server half: its originator had its final from the node that held it.
//! - a **server INVITE** this stack answered non-2xx: the a-leg's
//!   dialog-creating INVITE whose final the record keeps, Completed on it, the
//!   final repeated on Timer G until her ACK — the record may be ahead of the
//!   wire. And a re-INVITE a dialog refused and still awaits the ACK for
//!   ([`awaited_refusals`]), likewise.
//! - a **server INVITE** this stack answered 2xx and still awaits the ACK for:
//!   a dialog's answered INVITE, seeded in RFC 6026 Accepted with that 2xx, so
//!   a copy of its INVITE draws the 2xx and never reaches the rules.
//! - a **client non-INVITE** for every non-INVITE request record holding a
//!   sent request, relayed or this stack's own, on a live or a retired
//!   dialog: it retransmits the request as it left under its branch, so the
//!   final its target answered the dead node with is repeated to it
//!   (RFC 3261 §17.1.2.2, §17.2.2).
//! - a **server non-INVITE** for every non-INVITE record's received half —
//!   a relay's originator's request, or a request held for a later final —
//!   rebuilt from the record, so a copy is absorbed and the final leaves on
//!   it (§17.2.2). A relay past its deadline has none: it settles as its
//!   timeout, which answers its originator nothing.
//! - a **server non-INVITE** this stack answered, while its Completed state
//!   lasts ([`answered_seeds`]): the final as it left, sent once at the seed —
//!   the record may be ahead of the wire — and drawn again by a copy of the
//!   request (§17.2.2).

use std::collections::HashSet;
use std::net::SocketAddr;

use b2bua_sdk::event::CallEvent;
use call::{
    AnsweredRequest, Call, Dialog, Leg, OutboundInvite, RequestRecord, RetainedEmission,
    SentRequest, Unacked2xx,
};
use sip_message::generators::{generate_cancel, InviteClientTransactionHandle};
use sip_message::header::{same_branch, SentBy, Via};
use sip_message::{SipMessage, SipRequest, SipResponse, SipStr};
use sip_txn::{ServerTxnKey, TxnSeed};

use super::received_request::rebuild_received_request;
use super::seed_images::ImageReads;
use crate::rules::relay::rebuild_a_leg_invite;

/// Every in-flight transaction `call` names at `now_ms`, one seed per branch
/// and role. A sent non-INVITE request whose deadline passed is not in
/// flight: its record settles as a timeout ([`overdue_sent`]). Nor is a
/// dialling INVITE a dead hop left unanswered past its Timer B; at `i64::MIN`
/// every one of them reads in flight.
pub(in crate::router) fn seeds_for(call: &Call, now_ms: i64) -> Vec<TxnSeed> {
    seeds_reading(call, now_ms, &ImageReads::default())
}

/// [`seeds_for`], its image reads met by `reads`. The image of a dialling
/// INVITE is read once, whatever the dialogs it created.
pub(super) fn seeds_reading(call: &Call, now_ms: i64, reads: &ImageReads) -> Vec<TxnSeed> {
    let mut seeds = Vec::new();
    let mut branches = HashSet::new();
    for leg in std::iter::once(&call.a_leg).chain(call.b_legs.iter()) {
        let dialog_records = leg.dialogs.iter().flat_map(|d| {
            d.sent_invite
                .iter()
                .chain(d.answered_invite.iter())
                .chain(d.requests.iter())
                .map(move |r| (Some(d), r))
        });
        let dialled = leg.dialled_sent().map(|sent| (false, sent.branch.to_ascii_lowercase()));
        for (dialog, record) in leg.invite.iter().map(|r| (None, r)).chain(dialog_records) {
            let shares_dialled = dialog.is_some()
                && record.sent.is_none()
                && record.is_own()
                && is_dialling_invite(leg, record);
            if shares_dialled && dialled.as_ref().is_some_and(|d| branches.contains(d)) {
                continue;
            }
            for seed in record_seeds(call, leg, dialog, record, now_ms, reads) {
                // A client and a server transaction are told apart (RFC 3261
                // §17.1.3, §17.2.3): one of each may share a branch.
                let (server, via) = match &seed {
                    TxnSeed::ClientInvite { invite, .. }
                    | TxnSeed::ClientGivenUp { invite, .. }
                    | TxnSeed::ClientRejected { invite, .. } => (false, invite.top_via()),
                    TxnSeed::ServerInvite { request, .. } => (true, request.top_via()),
                    TxnSeed::ServerAccepted { response, .. } => (true, response.top_via()),
                    TxnSeed::ServerRejected { response, .. } => (true, response.top_via()),
                    TxnSeed::ClientNonInvite { request, .. } => (false, request.top_via()),
                    TxnSeed::ServerNonInvite { request, .. } => (true, request.top_via()),
                    TxnSeed::ServerNonInviteAnswered { response, .. } => (true, response.top_via()),
                };
                // One branch in any case is one transaction (§7.3.1).
                let branch = via.branch().unwrap_or_default().to_ascii_lowercase();
                if !branch.is_empty() && branches.insert((server, branch)) {
                    seeds.push(seed);
                }
            }
        }
    }
    seeds.extend(awaited_refusals(call, now_ms));
    seeds
}

/// `seeds` without the provisional a caller's server INVITE seed carries: a
/// reclaim restores the node's own record, which may be behind what the
/// backup's takeover copy sent the caller (ADR-0055 §8), so a provisional from
/// it could follow her final.
pub(super) fn without_provisional(seeds: Vec<TxnSeed>) -> Vec<TxnSeed> {
    seeds
        .into_iter()
        .map(|seed| match seed {
            TxnSeed::ServerInvite { request, to_tag, leg_id, .. } => {
                TxnSeed::ServerInvite { request, to_tag, provisional: None, leg_id }
            }
            other => other,
        })
        .collect()
}

/// The seeds of one request record `leg` holds — on the leg for its
/// dialog-creating INVITE, else on `dialog`.
fn record_seeds(
    call: &Call,
    leg: &Leg,
    dialog: Option<&Dialog>,
    record: &RequestRecord,
    now_ms: i64,
    reads: &ImageReads,
) -> Vec<TxnSeed> {
    let Some(dialog) = dialog else {
        return dialog_creating_seed(call, leg, record, now_ms, reads).into_iter().collect();
    };
    if dialog.answered_invite.as_ref() == Some(record) {
        let answered = record.invite.as_ref().and_then(|x| x.answered_2xx.as_ref());
        let accepted = answered
            .and_then(|retained| parse_response(retained, reads))
            .map(|response| TxnSeed::ServerAccepted { response, leg_id: Some(leg.leg_id.clone()) });
        return accepted.into_iter().collect();
    }
    if record.is_invite() {
        let mut seeds: Vec<TxnSeed> =
            sent_invite_seed(leg, dialog, record, now_ms, reads).into_iter().collect();
        if call::helpers::relayed_invite_pending(dialog) {
            seeds.extend(relayed_server_seed(call, leg, record));
        }
        return seeds;
    }
    // A relay whose sent half is overdue settles as its timeout, which owes
    // its originator nothing (RFC 4320 §4.2): its received half is not in
    // flight either.
    let overdue_relay =
        record.is_relay() && record.sent.is_some() && remaining_ms(record, now_ms).is_none();
    let mut seeds: Vec<TxnSeed> =
        client_non_invite_seed(record, now_ms, reads).into_iter().collect();
    if !record.is_own() && !overdue_relay {
        seeds.extend(server_non_invite_seed(call, leg, record));
    }
    seeds
}

/// The seed of a leg's dialog-creating INVITE while it has no final: the
/// caller's, this stack admitted, rebuilt from the call's snapshot of it; or
/// the one this stack dialled, with the CANCEL the record says was sent for
/// it, held until a provisional (RFC 3261 §9.1). That record may be ahead of
/// the wire, so the CANCEL may never have left, or behind it, so the INVITE may
/// have its final: the seed opens as an INVITE that drew no provisional and
/// sends it again, which the callee answers with its latest provisional,
/// releasing the CANCEL, or with its final, which ends the transaction with the
/// CANCEL unsent (§17.2.1). A record that does not rebuild the caller's INVITE
/// is never served (ADR-0052 §11): it seeds none. An INVITE whose hop is dead
/// ends at the Timer B its first copy started, and past it seeds none here
/// ([`given_up_seeds`](super::given_up_dialled::given_up_seeds)).
fn dialog_creating_seed(
    call: &Call,
    leg: &Leg,
    record: &RequestRecord,
    now_ms: i64,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let Some(dialled) = leg.outbound_invite() else {
        if leg.leg_id != call.a_leg.leg_id {
            return None;
        }
        if leg.invite_final_sent().is_some() {
            return rejected_seed_reading(leg, reads);
        }
        let request = rebuild_a_leg_invite(&call.a_leg_invite).ok()?;
        return Some(TxnSeed::ServerInvite {
            request,
            // The tag the a-leg's own responses carry (`ensure_a_dialog`),
            // else the one the call derives for it: what a provisional an
            // earlier owner showed carried (ADR-0055 §4).
            to_tag: Some(
                leg.own_tag
                    .clone()
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| b2bua_core::caller_tags::own(call)),
            ),
            provisional: leg
                .invite_provisional()
                .and_then(|retained| parse_emitted_response(retained, reads))
                .map(Box::new),
            leg_id: Some(leg.leg_id.clone()),
        });
    };
    if dialled.final_received.is_some() {
        return None;
    }
    let left = match dialled.timer_b_at_ms() {
        Some(ends_at) => Some(left_until(ends_at, OutboundInvite::TIMER_B_MS, now_ms)?),
        None => None,
    };
    let mut seed = dialled_seed(leg, dialled, record, reads)?;
    if let TxnSeed::ClientInvite { bound_ms, invite_left_ms, .. } = &mut seed {
        *bound_ms = left;
        *invite_left_ms = invite_left(leg, record, now_ms);
    }
    Some(seed)
}

/// What is left at `now_ms` of the INVITE bound the first copy of `record`, an
/// INVITE sent on `leg`, started: 0 once it ended, `None` where the record names
/// no end.
fn invite_left(leg: &Leg, record: &RequestRecord, now_ms: i64) -> Option<u64> {
    let ends_at = call::helpers::invite_deadline(leg, record)?;
    Some(u64::try_from(ends_at.saturating_sub(now_ms)).unwrap_or(0))
}

/// The client seed of the INVITE that dialled `leg`, `record` its request
/// record, with the CANCEL the record says was sent for it.
pub(super) fn dialled_seed(
    leg: &Leg,
    dialled: &OutboundInvite,
    record: &RequestRecord,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let cancel = dialled.cancel_sent.then(|| match &dialled.cancel_image {
        Some(image) => HeldCancel::Sent(image),
        None => HeldCancel::Rebuilt,
    });
    let provisional = drew_provisional(leg) && cancel.is_none();
    client_seed(record.sent.as_ref()?, provisional, cancel, reads)
}

/// Whether the record of `leg` holds a provisional of the INVITE that dialled
/// it, while that INVITE has no final: a dialog of the leg, early or ending on
/// a CANCEL. A 100 opens none, nor does a provisional without the To-tag RFC
/// 3261 §8.2.6.2 requires.
pub(super) fn drew_provisional(leg: &Leg) -> bool {
    !leg.dialogs.is_empty()
}

/// The seed of the caller's INVITE answered with the non-2xx final the record
/// keeps: Completed on it, so the final reaches her even when the record ran
/// ahead of the wire (RFC 3261 §17.2.1).
pub(in crate::router) fn rejected_seed(leg: &Leg) -> Option<TxnSeed> {
    rejected_seed_reading(leg, &ImageReads::default())
}

/// [`rejected_seed`], its image read met by `reads`.
fn rejected_seed_reading(leg: &Leg, reads: &ImageReads) -> Option<TxnSeed> {
    let (bytes, (host, port)) = leg.invite_rejection()?.wire();
    let response = match reads.read(bytes)? {
        SipMessage::Response(r) => r,
        SipMessage::Request(_) => return None,
    };
    let dest = sip_net::ip_socket_addr(host, port)?;
    Some(TxnSeed::ServerRejected {
        response,
        dest,
        leg_id: Some(leg.leg_id.clone()),
        bound_ms: None,
        awaits_ack: false,
    })
}

/// The client seed of the INVITE `leg`'s `dialog` last sent, `record`: while
/// the leg's dialling INVITE has no final; else, unless `record` is that
/// INVITE ([`is_dialling_invite`]), while it awaits its final (no 2xx taken,
/// not ended at Timer B), and, once its originator is answered
/// (`cancelled`), until 64·T1 past its first copy ([`settled_past_timer_b`]):
/// it is then held, sent no more
/// ([`given_up_seeds`](super::given_up_dialled::given_up_seeds)). A re-INVITE
/// records no provisional, and carries the
/// newest earlier ACK its record keeps (the older ones are record state the
/// rules read) and its CANCEL ([`reinvite_seed`]).
fn sent_invite_seed(
    leg: &Leg,
    dialog: &Dialog,
    record: &RequestRecord,
    now_ms: i64,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let sent = call::helpers::invite_image(leg, record)?;
    let initial_in_flight = leg.outbound_invite().is_some_and(|i| i.final_received.is_none());
    let round_open = !is_dialling_invite(leg, record)
        && call::helpers::invite_awaits_final(dialog)
        && !settled_past_timer_b(record, now_ms);
    if !(initial_in_flight || round_open) {
        return None;
    }
    let mut seed = if round_open {
        reinvite_seed(sent, record, reads)?
    } else {
        client_seed(sent, drew_provisional(leg), None, reads)?
    };
    if let TxnSeed::ClientInvite { ack_ahead, invite_left_ms, .. } = &mut seed {
        *invite_left_ms = invite_left(leg, record, now_ms);
        *ack_ahead = call::helpers::sent_exchange(dialog)
            .and_then(|x| x.earlier_acks.first())
            .and_then(|newest| {
                let (bytes, (host, port)) = newest.ack.wire();
                Some((bytes.to_vec(), sip_net::ip_socket_addr(host, port)?))
            });
    }
    Some(seed)
}

/// Whether `record` is a relayed INVITE whose originator is answered, 64·T1
/// past its first copy at `now_ms`: nothing on record ends it there, and no
/// copy of it leaves any more (RFC 3261 §17.1.1.2).
pub(super) fn settled_past_timer_b(record: &RequestRecord, now_ms: i64) -> bool {
    record.cancelled && record.invite.as_ref().is_some_and(|x| x.past_timer_b(now_ms))
}

/// The client seed of the re-INVITE `sent`, `record` its request record, with
/// the CANCEL its originator's CANCEL relayed (`cancel_relayed`, ADR-0065) or
/// its settling owes the target (`cancelled`), as it left where the record
/// keeps it, held until a provisional as the dialling INVITE's is (RFC 3261
/// §9.1).
pub(super) fn reinvite_seed(
    sent: &SentRequest,
    record: &RequestRecord,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let cancel = (record.cancelled || record.cancel_relayed).then(|| match &record.cancel_image {
        Some(image) => HeldCancel::Sent(image),
        None => HeldCancel::Rebuilt,
    });
    client_seed(sent, false, cancel, reads)
}

/// Whether `record`, held by a dialog of `leg`, is the leg's dialling INVITE:
/// a copy no seed sends again once the leg holds a final.
fn is_dialling_invite(leg: &Leg, record: &RequestRecord) -> bool {
    leg.dialled_cseq() == Some(record.outbound_cseq)
}

/// Whether the record is an INVITE's, whose transactions the INVITE seeds
/// above rebuild.
pub(super) fn invite_record(record: &RequestRecord) -> bool {
    record.method == "INVITE"
}

/// The seeds of the received non-INVITE requests `call` answered whose
/// server transactions are Completed at `now_ms`: each final, as it left,
/// sent once at the seed — the record may hold it before the wire saw it —
/// and drawn by each copy of its request (RFC 3261 §17.2.2). A re-INVITE's
/// are [`awaited_refusals`].
pub(super) fn answered_seeds(call: &Call, now_ms: i64) -> Vec<TxnSeed> {
    answered_reading(call, now_ms, &ImageReads::default())
}

/// [`answered_seeds`], its image reads met by `reads`.
pub(super) fn answered_reading(call: &Call, now_ms: i64, reads: &ImageReads) -> Vec<TxnSeed> {
    call.answered
        .iter()
        .filter(|a| a.method != "INVITE" && a.completed_at(now_ms))
        .filter_map(|a| kept_final(a, now_ms, reads).map(non_invite_seed))
        .collect()
}

/// The refusal of each re-INVITE whose ACK a dialog of `call` still awaits at
/// `now_ms`: the record may be ahead of the wire, so its originator, past its
/// Timer A on a provisional, may hold no final and ask for none. A refusal
/// whose ACK came is no seed, only what a copy of its re-INVITE draws. Nor is
/// one that does not read back, which costs the call nothing more.
fn awaited_refusals(call: &Call, now_ms: i64) -> Vec<TxnSeed> {
    if !dialogs(call).any(|d| d.refused_invite.is_some()) {
        return Vec::new();
    }
    call.answered
        .iter()
        .filter(|a| a.method == "INVITE" && a.completed_at(now_ms))
        .filter_map(|a| repeat_seed(call, a, now_ms))
        .filter(|seed| matches!(seed, TxnSeed::ServerRejected { awaits_ack: true, .. }))
        .collect()
}

fn dialogs(call: &Call) -> impl Iterator<Item = &Dialog> {
    std::iter::once(&call.a_leg).chain(&call.b_legs).flat_map(|l| l.dialogs.iter())
}

/// Whether a dialog of `call` still awaits the ACK of `refusal`, its final to
/// a re-INVITE ([`Dialog::refused_invite`]).
fn awaits_ack_of(call: &Call, refusal: &SipResponse) -> bool {
    let (ours, peers) = (refusal.to().tag(), refusal.from().tag());
    let cseq = i64::from(refusal.cseq().seq());
    dialogs(call)
        .filter(|d| ours == Some(d.our_tag.as_str()) && peers == Some(d.peer_tag.as_str()))
        .any(|d| d.refused_invite.is_some_and(|r| r.cseq == cseq))
}

fn non_invite_seed((response, dest, bound_ms): (SipResponse, SocketAddr, u64)) -> TxnSeed {
    TxnSeed::ServerNonInviteAnswered { response, dest, bound_ms, leg_id: None }
}

/// The seed a copy of the request `call` holds `answered` draws at `now_ms`:
/// its final, sent on the transaction the copy opened and held for what is
/// left of its Timer H or J (RFC 3261 §17.2.1, §17.2.2). `None` for an
/// accepted re-INVITE, and for a final that does not read back.
pub(super) fn repeat_seed(call: &Call, answered: &AnsweredRequest, now_ms: i64) -> Option<TxnSeed> {
    let kept = kept_final(answered, now_ms, &ImageReads::default())?;
    if answered.method != "INVITE" {
        return Some(non_invite_seed(kept));
    }
    let (response, dest, left) = kept;
    let awaits_ack = awaits_ack_of(call, &response);
    Some(TxnSeed::ServerRejected { response, dest, leg_id: None, bound_ms: Some(left), awaits_ack })
}

/// The final `answered` keeps, where it went and what is left at `now_ms` of
/// the time a copy draws it.
fn kept_final(
    answered: &AnsweredRequest,
    now_ms: i64,
    reads: &ImageReads,
) -> Option<(SipResponse, SocketAddr, u64)> {
    let kept = answered.response.as_ref()?;
    let response = parse_emitted_response(kept, reads)?;
    let (_, (host, port)) = kept.wire();
    let dest = sip_net::ip_socket_addr(host, port)?;
    let left = u64::try_from(answered.until_ms.saturating_sub(now_ms)).ok()?;
    Some((response, dest, left))
}

/// The client seed of a sent non-INVITE request: the request as it left and
/// the wire destination it was sent to. `None` when neither reads back.
fn client_non_invite_seed(
    record: &RequestRecord,
    now_ms: i64,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let sent = record.sent.as_ref()?;
    let bound_ms = remaining_ms(record, now_ms)?;
    let request = parse_request(&sent.image, reads)?;
    let dest = sip_net::ip_socket_addr(&sent.destination.host, sent.destination.port)?;
    Some(TxnSeed::ClientNonInvite { request, dest, bound_ms })
}

/// What is left at `now_ms` of the Timer F `record`'s sent request started;
/// `None` once its deadline passed.
fn remaining_ms(record: &RequestRecord, now_ms: i64) -> Option<u64> {
    let full = RequestRecord::TIMER_F_MS;
    match record.deadline_ms {
        Some(at) => left_until(at, full, now_ms),
        None => u64::try_from(full).ok(),
    }
}

/// What is left at `now_ms` of a timer of `full` ms that ends `at_ms`; `None`
/// once it ended.
pub(super) fn left_until(at_ms: i64, full: i64, now_ms: i64) -> Option<u64> {
    let left = at_ms.saturating_sub(now_ms).min(full);
    u64::try_from(left).ok().filter(|left| *left > 0)
}

/// The timeout each sent non-INVITE request of `call` whose deadline passed
/// by `now_ms` owes the call: its transaction gave up on the node that sent
/// it, or would have (RFC 3261 §17.1.2.2), so the copy settles its record as
/// that node's timeout would have. A keepalive probe owes none: its answer
/// went to the node that sent it.
pub(super) fn overdue_sent(call: &Call, now_ms: i64) -> Vec<CallEvent> {
    call::helpers::every_record(call)
        .filter(|(_, _, r)| !invite_record(r) && !r.is_keepalive() && r.sent.is_some())
        .filter(|(_, _, r)| remaining_ms(r, now_ms).is_none())
        .filter_map(|(leg, _, r)| {
            let sent = r.sent.as_ref()?;
            Some(CallEvent::Timeout {
                branch: sent.branch.clone(),
                call_ref: Some(call.call_ref.clone()),
                leg_id: Some(leg.leg_id.clone()),
                method: Some(r.method.clone()),
                cseq: u32::try_from(r.outbound_cseq).ok()?,
                destination: None,
                timeout_kind: call::TxnTimeoutKind::Response,
                incarnation: Some(call.incarnation().to_string()),
            })
        })
        .collect()
}

/// The server seed of a non-INVITE record's received half: the request
/// rebuilt from the record, attributed to the leg it arrived on — a relay's
/// originator is the peer of the leg it was relayed toward.
fn server_non_invite_seed(call: &Call, leg: &Leg, record: &RequestRecord) -> Option<TxnSeed> {
    let request = rebuild_received_request(record)?;
    let arrived_on = if record.is_held() {
        leg.leg_id.clone()
    } else {
        call::helpers::get_peer(call, &leg.leg_id)
            .map(str::to_string)
            .unwrap_or_else(|| call.a_leg.leg_id.clone())
    };
    Some(TxnSeed::ServerNonInvite { request, leg_id: Some(arrived_on) })
}

/// Whether `branch` names a server seed an INVITE can be a copy of: the
/// caller's unanswered initial INVITE ([`names_unanswered_caller_invite`]), a
/// relayed INVITE still pending on one of `call`'s dialogs, or an INVITE a
/// dialog answered 2xx, the answered initial INVITE's included.
pub(in crate::router) fn names_server_branch(call: &Call, branch: &str) -> bool {
    if branch.is_empty() {
        return false;
    }
    if names_unanswered_caller_invite(call, branch) {
        return true;
    }
    let relayed = dialogs(call)
        .filter(|d| call::helpers::relayed_invite_pending(d))
        .filter_map(|d| d.sent_invite.as_ref())
        .filter_map(pending_via)
        .any(|v| v.branch().is_some_and(|b| same_branch(b, branch)));
    relayed
        || dialogs(call)
            .filter_map(call::helpers::answered_2xx)
            .filter_map(|retained| parse_response(retained, &ImageReads::default()))
            .any(|r| r.top_via().branch().is_some_and(|b| same_branch(b, branch)))
}

/// Whether `branch` names the caller's dialog-creating INVITE while it has no
/// final: the server INVITE the seeds rebuild whole from the call's snapshot
/// of it, so a copy of it is absorbed there.
pub(in crate::router) fn names_unanswered_caller_invite(call: &Call, branch: &str) -> bool {
    let a_leg = &call.a_leg;
    if branch.is_empty() || a_leg.invite_final_sent().is_some() {
        return false;
    }
    let seed = a_leg
        .invite
        .as_ref()
        .and_then(|r| dialog_creating_seed(call, a_leg, r, i64::MIN, &ImageReads::default()));
    matches!(seed, Some(TxnSeed::ServerInvite { request, .. })
        if request.top_via().branch().is_some_and(|b| same_branch(b, branch)))
}

/// The server transaction of `call`'s caller's initial INVITE.
pub(in crate::router) fn caller_invite_key(call: &Call) -> Option<ServerTxnKey> {
    ServerTxnKey::of(&rebuild_a_leg_invite(&call.a_leg_invite).ok()?)
}

/// Whether `req` names the server transaction of `call`'s caller's initial
/// INVITE, top-Via branch and sent-by: it retransmits that INVITE (RFC 3261
/// §17.2.3), answered or not.
pub(in crate::router) fn names_caller_invite(call: &Call, req: &SipRequest) -> bool {
    ServerTxnKey::of(req).is_some_and(|key| caller_invite_key(call) == Some(key))
}

/// The INVITE server transaction the originator's request of the pending
/// relayed re-INVITE `p` opened here: its top-Via branch and sent-by.
pub(in crate::router) fn relayed_server_key(p: &RequestRecord) -> Option<ServerTxnKey> {
    let via = pending_via(p)?;
    let branch = via.branch().filter(|b| !b.is_empty())?.to_string();
    Some(ServerTxnKey::invite(branch, SentBy::of(&via)))
}

/// The originator's top Via a pending relayed request was received with.
pub(super) fn pending_via(p: &RequestRecord) -> Option<Via> {
    let top_via = p.source_vias.first()?;
    Via::first_of_line(&SipStr::owned(top_via)).ok()
}

/// The CANCEL of an INVITE the record says was sent, as a client seed holds
/// it until a provisional (RFC 3261 §9.1).
#[derive(Clone, Copy)]
enum HeldCancel<'a> {
    /// The CANCEL as it left (§17.1.2.2: a retransmission is the request it
    /// repeats).
    Sent(&'a [u8]),
    /// The CANCEL rebuilt from the INVITE, stating nothing beyond what it
    /// echoes: the record holds none as it left.
    Rebuilt,
}

/// The client seed of the INVITE `sent`: the INVITE as it left, the wire
/// destination it was sent to, whether the record holds a provisional for it,
/// and the CANCEL of it the record says was sent (RFC 3261 §9.1), rebuilt
/// where its image does not read ([`ImageReads::held_cancel`]). `None` where
/// the INVITE's image or destination does not read, or the CANCEL does not
/// rebuild: nothing can be rebuilt from it.
fn client_seed(
    sent: &SentRequest,
    provisional: bool,
    cancel: Option<HeldCancel<'_>>,
    reads: &ImageReads,
) -> Option<TxnSeed> {
    let invite = parse_request(&sent.image, reads)?;
    let dest = sip_net::ip_socket_addr(&sent.destination.host, sent.destination.port)?;
    let cancel = match cancel {
        None => None,
        Some(HeldCancel::Sent(image)) => match reads.held_cancel(image) {
            Some(cancel) => Some(Box::new(cancel)),
            None => Some(Box::new(rebuilt_cancel(&invite)?)),
        },
        Some(HeldCancel::Rebuilt) => Some(Box::new(rebuilt_cancel(&invite)?)),
    };
    Some(TxnSeed::ClientInvite {
        invite,
        dest,
        provisional,
        cancel,
        ack_ahead: None,
        bound_ms: None,
        invite_left_ms: None,
    })
}

/// The CANCEL of `invite` echoing what §9.1 has it echo and stating nothing
/// more; `None`, warned, where it makes no message.
fn rebuilt_cancel(invite: &SipRequest) -> Option<SipRequest> {
    let handle = InviteClientTransactionHandle { original_invite: invite.clone() };
    generate_cancel(&handle, &[])
        .inspect_err(|e| {
            tracing::warn!(call_id = %invite.call_id(), error = %e,
                "client transaction not seeded: its CANCEL makes no message");
        })
        .ok()
}

/// The server seed for a relayed INVITE pending on one of `leg`'s dialogs:
/// the originator's request rebuilt from the snapshot, keyed by its top-Via
/// branch and sent-by, answered under the To-tag its To already carries,
/// attributed to the originator's leg.
fn relayed_server_seed(call: &Call, leg: &Leg, pending: &RequestRecord) -> Option<TxnSeed> {
    let request = rebuild_received_request(pending)?;
    let to_tag = request.to().tag().map(str::to_string);
    let originator = call::helpers::get_peer(call, &leg.leg_id)
        .map(str::to_string)
        .unwrap_or_else(|| call.a_leg.leg_id.clone());
    Some(TxnSeed::ServerInvite { request, to_tag, provisional: None, leg_id: Some(originator) })
}

/// A request re-parsed from the bytes a record keeps it as.
fn parse_request(bytes: &[u8], reads: &ImageReads) -> Option<SipRequest> {
    match reads.read(bytes)? {
        SipMessage::Request(r) => Some(r),
        SipMessage::Response(_) => None,
    }
}

/// The retained 2xx re-parsed from the datagram it left as.
fn parse_response(retained: &Unacked2xx, reads: &ImageReads) -> Option<SipResponse> {
    parse_emitted_response(&retained.emission, reads)
}

/// A retained response re-parsed from the datagram it left as.
fn parse_emitted_response(emission: &RetainedEmission, reads: &ImageReads) -> Option<SipResponse> {
    match reads.read(emission.wire().0)? {
        SipMessage::Response(r) => Some(r),
        SipMessage::Request(_) => None,
    }
}

#[cfg(test)]
mod tests;
