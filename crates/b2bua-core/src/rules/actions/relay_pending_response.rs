//! Relaying a response that answers a request this stack relayed (§8.1.3.3):
//! rebuilt from the snapshot taken as the request was relayed, so it echoes
//! the originator's Via/From/To/CSeq; or answering its originator locally in
//! place of that final.

use call::helpers::{RecordHolder, Scope};
use call::{Call, RSeq, RequestRecord};
use sip_message::generators::{self, RelayScope, RelaySituation};
use sip_message::header::{From, HeaderValue};
use sip_message::{Method, SipStr};

use crate::config::RelayedOptionsAdvertisement;
use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::capabilities;
use crate::rules::relay;

use super::relay_response::Relaying;
use super::show_provisional::shown_tag_of;
use super::snapshot_answer::{snapshot_response_opts, via_response_target};
use super::{ActionExecutor, Owed, Settle};

impl ActionExecutor<'_> {
    /// Relay `r`, the response to the relayed request `pending` kept by
    /// `holder`, toward its originator; a reliable provisional leaves under
    /// this stack's own `RSeq` where RFC 3262 admits one at all. A 2xx to a
    /// re-INVITE advertises this face's capability set (RFC 3261 §13.2.1); a
    /// 2xx to OPTIONS advertises what `relayed_options_advertisement` names
    /// (§11.2). A 401 or 407 whose challenge the relay withholds leaves as 403
    /// ([`generators::challenge_less_as_forbidden`]).
    pub(super) fn relay_pending_response(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        r: &Relaying<'_>,
        holder: RecordHolder,
        pending: RequestRecord,
    ) {
        let (status, target_leg, source_leg_id) =
            (r.status, r.target_leg, r.source_leg_id.as_str());
        // §18.2.2: a relayed response goes to the originator's top Via
        // response target, and the snapshot holds that Via as stamped on
        // receipt (§18.2.1, RFC 3581 §4). A Via no
        // reader accepts names no address — drop the relay and say so
        // (the originator retransmits, then times out its own request).
        // Answering it toward a fabricated destination would post the
        // caller's response to whatever that address happens to be; a
        // loopback fallback would swallow it silently.
        let Some(dest) = pending.source_vias.first().and_then(|v| via_response_target(v)) else {
            tracing::warn!(
                call_ref = %call.call_ref,
                leg_id = %source_leg_id,
                status,
                "relayed response dropped — the originator's top Via does not read, so it \
                 names no destination"
            );
            return;
        };
        // The B2BUA's Contact rides only where it establishes a dialog
        // or answers a target refresh (`response_states_own_contact`) —
        // a relayed 200 to PRACK/OPTIONS/INFO/MESSAGE states none, and a
        // relayed 3xx / 485 carries the peer's targets in passthrough.
        let contact = relay::leg_contact(call, target_leg).filter(|_| {
            generators::response_states_own_contact(&Method::from_wire(&r.cseq_method), status)
        });
        let mut transparent_headers = r.passthrough(
            fx,
            relay::relay_response_passthrough_headers(
                r.resp,
                self.config
                    .relay_scope(
                        RelayScope::response_carrying(r.source_body),
                        RelaySituation::response(
                            status,
                            r.resp.cseq().method(),
                            relay::toward_leg(target_leg),
                        ),
                    )
                    .stamped(pending.source_timestamp.as_deref()),
            ),
        );
        if r.cseq_method == "INVITE" && (200..300).contains(&status) {
            let caps = capabilities::relaying_for_leg(call, target_leg, &transparent_headers);
            relay::stamp_advertisement(&mut transparent_headers, &r.transform.add_headers, &caps);
        }
        if r.cseq_method == "OPTIONS"
            && (200..300).contains(&status)
            && self.config.relayed_options_advertisement == RelayedOptionsAdvertisement::NodeSet
        {
            relay::stamp_options_advertisement(
                &mut transparent_headers,
                &r.transform.add_headers,
                &self.config.node_capabilities,
            );
        }
        let (status, reason) =
            generators::challenge_less_as_forbidden(status, &r.reason, &transparent_headers);
        // A reliable provisional leaves toward the originator under
        // THIS stack's number — it is the UAS of that face, and RFC
        // 3262 §3 makes the sequence the sender's, per transaction —
        // recorded so the PRACK naming it translates back, and only
        // where §3 admits one at all (`admits_reliable_provisional`:
        // an INVITE whose originator offered `100rel`). Otherwise it
        // leaves as an ordinary provisional, shown to no one, and the
        // engine PRACKs the responder: it offered the extension there,
        // the originator did not.
        let mut ladder: Option<(String, RSeq)> = None;
        if relay::reliable_rseq(r.resp).is_some() && (101..200).contains(&status) {
            let shown_tag = call::helpers::admits_reliable_provisional(&pending)
                .then(|| shown_tag_of(&pending))
                .flatten();
            match shown_tag {
                Some(shown_tag) => {
                    ladder = self
                        .own_relayed_rseq(
                            call,
                            true,
                            &shown_tag,
                            pending.inbound_cseq,
                            source_leg_id,
                            r.resp,
                            &mut transparent_headers,
                            r.carried_sdp,
                        )
                        .map(|rseq| (shown_tag, rseq));
                }
                None => relay::strip_reliability(&mut transparent_headers),
            }
        }
        // The dialog the answered request came in on: its sender's tag. A
        // relay of a dialog the answer retired leaves as written: its
        // description belongs to no session this stack keeps, and never
        // moves the answered one's (RFC 3264 §8).
        let dialog = From::parse(&SipStr::owned(&pending.source_from))
            .ok()
            .and_then(|from| from.tag().map(str::to_string))
            .map(|peer_tag| call::DialogId {
                our_tag: shown_tag_of(&pending).unwrap_or_default(),
                peer_tag,
            });
        let later = match &holder {
            RecordHolder::Retired(_) => None,
            RecordHolder::Dialog(_) => later_relayed(
                call,
                r,
                &pending,
                (target_leg, dialog.as_ref()),
                &transparent_headers,
            ),
        };
        let (body, content_type, transparent_headers) = match later {
            Some(relay::LaterResponse::Withholds) => {
                relay::without_description_in(&r.body, r.content_type.as_ref(), transparent_headers)
            }
            _ => (r.body.clone(), r.content_type.clone(), transparent_headers),
        };
        let relay_body = match &holder {
            RecordHolder::Retired(_) => body,
            RecordHolder::Dialog(_) => {
                let description =
                    relay::description_in(&body, content_type.as_ref(), &transparent_headers);
                relay::continue_on_leg(
                    call,
                    target_leg,
                    dialog.as_ref(),
                    relay::Author::Leg(source_leg_id),
                    relay::Carried::answering(&Method::from_wire(&r.cseq_method), status),
                    answers_relayed_offer(r, &pending, later),
                    body,
                    description,
                    self.config.sdp_form.as_ref(),
                )
            }
        };
        if let RecordHolder::Dialog(answered_on) = &holder {
            if answers_sent_offer(r, &pending) {
                relay::note_offer_answered(call, source_leg_id, answered_on);
            }
        }
        let opts = snapshot_response_opts(
            &pending,
            &r.cseq_method,
            relay_body,
            content_type,
            transparent_headers,
            contact,
        );
        let Ok(mut relayed) = generators::generate_relayed_response(status, reason, &opts) else {
            tracing::warn!(
                call_ref = %call.call_ref,
                leg_id = %source_leg_id,
                status,
                "relayed response dropped — the originator's request lines make no response"
            );
            return;
        };
        if status >= 200 {
            self.close_relayed_transaction(call, fx, r, &holder);
        }
        // RFC 3261 §13.3.1.4 (in-dialog): a **2xx to a re-INVITE the
        // originator (either face) issued** was relayed via that face's
        // server txn, which goes `Completed` on this final and will NOT
        // retransmit it — so a lost originator ACK strands the
        // renegotiation. Retain the exact outbound bytes on the
        // originator's dialog + arm its ladder (`retain_reinvite_2xx`),
        // keyed by the CSeq the relayed 2xx echoes — the originator's
        // re-INVITE CSeq, which only its own ACK carries. Only a
        // genuine originator re-INVITE reaches here: the initial 2xx
        // carries no relay snapshot (it takes the per-fork branch
        // below), and a B2BUA-originated re-INVITE (realign / reroute /
        // promote, whose 2xx is ACKed by the B2BUA itself) leaves no
        // snapshot either — so a restored or realign leg never arms this.
        if r.cseq_method == "INVITE" && (200..300).contains(&status) {
            // RFC 3261 §13.2.2.4 on the ANSWERING leg — `confirm_dialog`'s
            // in-dialog twin: the ACK this 2xx owes is the originator's
            // own, relayed end-to-end when it arrives, so arm the
            // obligation for the CSeq it carries (the originator's own
            // re-INVITE CSeq). Its emission mints the ACK's client
            // transaction and retains the branch every later copy of the
            // 2xx is re-ACKed on. The ladder below is discharged by
            // RECEIVING that ACK (the engine matches it on the
            // originator's dialog), never by relaying it.
            call::helpers::set_awaited_ack_cseq(call, source_leg_id, Some(pending.inbound_cseq));
            relay::owe_answer_in_ack(call, source_leg_id, r.resp, pending.inbound_cseq);
            self.retain_reinvite_2xx(call, fx, &mut relayed, dest.clone(), target_leg);
        }
        let mut effect = OutboundSipEffect {
            body: OutboundBody::Response(relayed),
            mode: OutboundTxnMode::ServerResponse,
            destination: dest,
            label: format!("{status} {} → {target_leg}", r.cseq_method),
            leg_id: Some(target_leg.to_string()),
            provenance: Provenance::Relayed,
        };
        // A reliable provisional leaving under our own number is ours
        // to repeat until PRACKed (RFC 3262 §3): retain it + arm the
        // ladder on the face it left on.
        if let Some((shown_tag, rseq)) = ladder {
            self.arm_reliable_provisional_ladder(call, fx, &mut effect, &shown_tag, rseq);
        }
        fx.outbound.push(effect);
    }

    /// Answer the originator of the non-INVITE relay the current final closes
    /// with this stack's own `status` in place of that final
    /// ([`super::settle::answer_relay`]), and close the relay's record so no
    /// later answer of its target is a second final (§17.2.1). Anything but a
    /// final to a non-INVITE relay draws nothing.
    pub(super) fn answer_relay_originator(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &b2bua_sdk::model::RuleContext,
        status: u16,
        reason: &str,
    ) {
        if !ctx.response().is_some_and(|r| r.status() >= 200) {
            return;
        }
        let relayed =
            ctx.resolved.record.as_deref().filter(|(_, r)| r.is_relay() && !r.is_invite());
        let Some((holder, pending)) = relayed.cloned() else { return };
        let leg_id = ctx.source_leg_id;
        super::settle::answer_relay(call, fx, leg_id, holder.id(), &pending, status, reason);
        call::helpers::close_record(call, leg_id, &holder, pending.outbound_cseq);
    }

    /// §8.1.3.3 / §14.1: the snapshot correlates EVERY response of the
    /// transaction back to the originator, so it outlives a relayed
    /// provisional (a re-INVITE may send 18x THEN a non-2xx final) and is
    /// removed on the final `r`, after which the transaction has no response.
    fn close_relayed_transaction(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        r: &Relaying<'_>,
        holder: &RecordHolder,
    ) {
        let source_leg_id = r.source_leg_id.as_str();
        // The final ends this transaction: the PRACKs its responder
        // is owed leave first, a 2xx leaving the offer of the dialog
        // it confirms to the ACK (RFC 3262 §4, §5), and its
        // provisionals stop repeating on the face they were shown
        // (§3, RFC 3261 §17.2.1). This transaction's alone — a
        // re-INVITE's final is not the setup's.
        if r.cseq_method == "INVITE" {
            let confirmed = (200..300).contains(&r.status).then_some(r.to_tag.as_str());
            self.settle_owed_pracks(
                call,
                fx,
                Owed::Invite { leg: source_leg_id, cseq: r.cseq_num },
                Settle::AtFinal { confirmed },
            );
            self.retire(call, fx, Scope::Transaction { leg_id: source_leg_id, cseq: r.cseq_num });
        }
        call::helpers::close_record(call, source_leg_id, holder, r.cseq_num);
    }
}

/// What `r`, a response to the relayed re-INVITE `pending`, carries toward
/// the originator on its dialog `on` (`target`'s, `dialog`), its description
/// stated beside `lines`, once a reliable provisional of that re-INVITE that
/// left there carried the answer to its offer (RFC 3262 §5): a later
/// description the originator ignores ([`relay::later_response`]). `None`
/// before that answer, for any other method or an offerless re-INVITE.
fn later_relayed(
    call: &mut Call,
    r: &Relaying<'_>,
    pending: &RequestRecord,
    (target, dialog): (&str, Option<&call::DialogId>),
    lines: &[sip_message::SipHeader],
) -> Option<relay::LaterResponse> {
    let answered = r.cseq_method == "INVITE"
        && pending.offered
        && shown_tag_of(pending).is_some_and(|shown| {
            b2bua_sdk::open_offer::answer_shown(call, &shown, pending.inbound_cseq)
        });
    if !answered {
        return None;
    }
    let stated = relay::description_of(&r.body, r.content_type.as_ref(), lines);
    relay::later_response(call, target, dialog, relay::Author::Leg(&r.source_leg_id), stated)
}

/// The originator's offer `r`, a response to the relayed request `pending`,
/// answers (RFC 3264 §6): the one the request carried as it crossed, unread
/// where it crossed as none the stack could read; none where the response is
/// a later one the originator ignores (`later`), repeating the session it
/// holds ([`relay::Answers::Given`]).
fn answers_relayed_offer<'a>(
    r: &Relaying<'_>,
    pending: &'a RequestRecord,
    later: Option<relay::LaterResponse>,
) -> relay::Answers<'a> {
    match pending.offer_crossed.as_deref() {
        _ if later == Some(relay::LaterResponse::Repeats) => relay::Answers::Given,
        Some(crossed) => relay::Answers::Crossed(crossed),
        None if pending.offered && offers_in(&r.cseq_method) => relay::Answers::Unread,
        None => relay::Answers::Nothing,
    }
}

/// Whether `r`, a response to the relayed request `pending`, answers the
/// offer that request carried to its responder (RFC 3264 §4): a 2xx to an
/// INVITE, UPDATE or PRACK that carried one.
fn answers_sent_offer(r: &Relaying<'_>, pending: &RequestRecord) -> bool {
    pending.offered && (200..300).contains(&r.status) && offers_in(&r.cseq_method)
}

/// A request of `method` can carry an offer (RFC 3262 §5, RFC 3311 §5.1).
fn offers_in(method: &str) -> bool {
    matches!(method, "INVITE" | "UPDATE" | "PRACK")
}
