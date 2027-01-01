//! A description whose media security is not negotiated (RFC 4568), on a node
//! that seals keys: an offer is refused 488, the caller's first before the
//! relay is asked ([`first_offer_refused`]), one inside the dialog by the core
//! rule `relay-unsecured-offer` ([`unsecured_offer_rules`]), the dialog going
//! on under the keys it has (RFC 4568 §7.1.4); any other description, which
//! nothing refuses, ends the call ([`breaks_negotiation`]). An unreliable
//! provisional does neither: its final decides.

use b2bua_sdk::model::{
    Match, RuleAction, RuleContext, RuleDefinition, RuleHandleResult, CORE_LAYER,
};
use call::features::{SideSecurity, SrtpSuite};
use call::{Call, Direction, Leg};
use sip_message::header::RAck;
use sip_message::sdp_secure::{accept_offer, accept_plain_offer, stream_security};
use sip_message::{anchored_stream, Method, SipMessage, SipRequest, SipResponse, StreamAddress};

use super::heard::{answers_dialling_invite, dialled_an_offer};
use super::refreshed::lines_refreshed;
use super::{
    anchor_of, facing, granted_in, AnchorSideId, CallAnchor, EarlyKey, KeysRefused, PartyKey,
};
use crate::rules::relay::Part;

/// The rule that refuses an in-dialog offer that would change how its
/// author's side is secured: CORE, overriding the rules that relay a
/// re-INVITE or an UPDATE.
pub fn unsecured_offer_rules() -> Vec<RuleDefinition> {
    vec![RuleDefinition::core(
        "relay-unsecured-offer",
        CORE_LAYER,
        &["relay-reinvite", "relay-update"],
        Match::request()
            .methods(&["INVITE", "UPDATE"])
            .filter(|ctx| offer_refused_for(ctx).is_some()),
        |ctx| Some(refuse(offer_refused_for(ctx)?)),
    )]
}

/// Why the event, an offer inside a dialog, is refused for its keys; `None`
/// for any other event and for an offer that is not.
pub(crate) fn offer_refused_for(ctx: &RuleContext) -> Option<KeysRefused> {
    let side = match ctx.direction {
        Direction::FromA => AnchorSideId::Caller,
        Direction::FromB => AnchorSideId::Callee,
    };
    inside_refused(ctx.call.ext(), (side, ctx.source_leg_id), ctx.request()?)
}

/// Why `req`, an offer received on `leg_id` of `call` inside a dialog, is
/// refused for its keys, and the side it came on; `None` for any other
/// request.
pub fn offer_keys_refused(
    call: &Call,
    leg_id: &str,
    req: &SipRequest,
) -> Option<(AnchorSideId, KeysRefused)> {
    let side = facing(call, leg_id);
    Some((side, inside_refused(call.ext.as_ref(), (side, leg_id), req)?))
}

fn inside_refused(
    ext: Option<&call::ExtMap>,
    (side, leg_id): (AnchorSideId, &str),
    req: &SipRequest,
) -> Option<KeysRefused> {
    req.to().tag()?;
    if !matches!(req.method(), Method::Invite | Method::Update) {
        return None;
    }
    let anchor = granted_in(ext).filter(|anchor| anchor.keys_sealed)?;
    let early = EarlyKey::new(leg_id, req.from().tag().unwrap_or_default());
    anchor.judged(side, Some(&early), Part::Offer, req.sdp()?).err()
}

fn refuse(why: KeysRefused) -> RuleHandleResult {
    RuleHandleResult::new(vec![RuleAction::Respond {
        status: 488,
        reason: why.reason(),
        body: vec![],
        content_type: None,
    }])
}

/// Why `sdp`, the caller's first offer, is refused where her side is to be
/// secured as `security` states; `None` where it is not, and where it states
/// no stream to anchor.
pub fn first_offer_refused(security: &SideSecurity, sdp: &[u8]) -> Option<KeysRefused> {
    let stated = stream_security(sdp)?;
    let judged = match security.suites() {
        Some(suites) => {
            let allowed: Vec<&str> = suites.iter().copied().map(SrtpSuite::name).collect();
            accept_offer(&stated, &allowed, &[]).map(|_| ())
        }
        None => accept_plain_offer(&stated),
    };
    judged.err().map(KeysRefused::from)
}

/// Why `message`, received on `leg_id` of `call`, breaks the negotiation of
/// its side's keys by a description nothing refuses: an answer that takes no
/// line offered, or an offer in a response or a PRACK none of whose lines may
/// be taken; or by an answer nothing renews the relay's keys for: one that
/// moves its party, or a fork's under another suite than the callee is spoken
/// to under. `None` for any other message: an INVITE's or an UPDATE's offer
/// is refused by its rule, an unreliable provisional settles nothing, a copy
/// of a message already taken ([`is_copy`]) states nothing new, and a callee
/// another leg took the place of answers a refresh of his own session alone.
pub(crate) fn breaks_negotiation(
    call: &Call,
    leg_id: &str,
    message: &SipMessage,
) -> Option<KeysRefused> {
    let anchor = anchor_of(call).filter(|anchor| anchor.keys_sealed)?;
    let (tag, sdp, part) = match message {
        SipMessage::Request(req) => (req.from().tag(), req.sdp()?, part_of_request(call, req)?),
        SipMessage::Response(resp) => {
            (resp.to().tag(), resp.sdp()?, part_of_response(call, leg_id, resp)?)
        }
    };
    if is_copy(call, leg_id, message) {
        return None;
    }
    let early = EarlyKey::new(leg_id, tag.unwrap_or_default());
    let side = facing(call, leg_id);
    let refreshed = match message {
        SipMessage::Response(resp) => lines_refreshed(call, leg_id, resp),
        SipMessage::Request(_) => None,
    };
    if refreshed.is_some() && !anchor.keys_offered_on(side, leg_id) {
        return None;
    }
    let judged = match refreshed {
        Some(offered) => anchor.judged_refresh(side, &offered, sdp),
        None => anchor.judged(side, Some(&early), part, sdp),
    };
    let line = match judged {
        Ok(line) => line?,
        Err(why) => return Some(why),
    };
    match part {
        Part::Answer(_) if moves(&anchor, side, sdp) => Some(KeysRefused::MovedInAnswer),
        Part::Dialling if answers_as_another_fork(&anchor, message, line) => {
            Some(KeysRefused::ForkSuite)
        }
        _ => None,
    }
}

/// Whether `sdp`, an answer by `side`'s party, states another address than
/// the relay speaks to it at. Not before the answer on the callee side, whose
/// forks share its keys.
fn moves(anchor: &CallAnchor, side: AnchorSideId, sdp: &[u8]) -> bool {
    let stated = anchored_stream(sdp).and_then(|stated| stated.address);
    let Some(StreamAddress::At { rtp, .. }) = stated else { return false };
    (side == AnchorSideId::Caller || anchor.answered)
        && anchor.spoken_at(side).is_some_and(|at| at != rtp)
}

/// Whether `message`, a 2xx to the INVITE that dialled a leg, takes `line`, of
/// another suite than the callee is spoken to under.
fn answers_as_another_fork(anchor: &CallAnchor, message: &SipMessage, line: PartyKey) -> bool {
    let answers = matches!(message, SipMessage::Response(resp) if resp.status() >= 200);
    let served = anchor.callee.secured.as_ref().is_none_or(|side| side.serves(line.suite));
    answers && !served
}

/// Whether `message`, on `leg_id`, repeats one already taken: an ACK while no
/// 2xx of its INVITE awaits one, or a 2xx to an INVITE whose 2xx was taken or
/// that a later INVITE of its dialog replaced (RFC 3261 §13.2.2.4,
/// §13.3.1.4). The transaction layer absorbs the copies of any other.
fn is_copy(call: &Call, leg_id: &str, message: &SipMessage) -> bool {
    let Some(leg) = call::helpers::find_leg(call, leg_id) else { return false };
    match message {
        SipMessage::Request(req) if req.method() == Method::Ack => {
            let dialog = leg.dialogs.of_request(req.to().tag(), req.from().tag());
            let answered =
                dialog.and_then(|dialog| dialog.answered_invite.as_ref()?.invite.as_ref());
            let awaited = answered.and_then(|invite| invite.answered_2xx.as_ref());
            awaited.is_none_or(|unacked| unacked.cseq != i64::from(req.cseq().seq()))
        }
        SipMessage::Response(resp) => repeats_a_2xx(call, leg_id, resp),
        SipMessage::Request(_) => false,
    }
}

/// [`is_copy`] of `resp`, a final to an INVITE.
pub(super) fn repeats_a_2xx(call: &Call, leg_id: &str, resp: &SipResponse) -> bool {
    if resp.cseq().method() != Method::Invite || resp.status() < 200 {
        return false;
    }
    let Some(leg) = call::helpers::find_leg(call, leg_id) else { return false };
    let tag = resp.to().tag().unwrap_or_default();
    let sent = leg.dialogs.iter().find(|dialog| dialog.peer_tag == tag);
    let sent = sent.and_then(|dialog| dialog.sent_invite.as_ref());
    sent.is_some_and(|sent| {
        let taken = sent.invite.as_ref().is_some_and(|invite| {
            invite.awaited_ack_cseq.is_some() || invite.emitted_ack.is_some()
        });
        taken || sent.outbound_cseq != i64::from(resp.cseq().seq())
    })
}

/// The part of the description `req` carries, where nothing can refuse it.
fn part_of_request(call: &Call, req: &SipRequest) -> Option<Part<'static>> {
    match req.method() {
        Method::Ack => Some(Part::Answer(None)),
        Method::Prack if answers_a_provisional(call, req) => Some(Part::Answer(None)),
        Method::Prack => Some(Part::Offer),
        _ => None,
    }
}

/// Whether `prack` answers the offer of the provisional it names (RFC 3262
/// §5).
fn answers_a_provisional(call: &Call, prack: &SipRequest) -> bool {
    let named = || {
        let rack = prack.header::<RAck>()?.ok()?;
        let shown = prack.to().tag()?;
        let id = call::helpers::responder_of(call, shown, call::RSeq(rack.rseq()))?;
        let leg = call::helpers::find_leg(call, &id.leg)?;
        let dialog = call::helpers::dialog_with_peer(leg, &id.responder_tag)?;
        dialog.owed_answer.as_ref()?.prack_offer(id.rseq).map(|_| ())
    };
    named().is_some()
}

/// The part of the description `resp`, on `leg_id`, carries, where the
/// exchange holds it: in a 2xx, or in a reliable provisional.
fn part_of_response(call: &Call, leg_id: &str, resp: &SipResponse) -> Option<Part<'static>> {
    let settles = match resp.status() {
        101..=199 => b2bua_sdk::provisional::reliable_rseq(resp).is_some(),
        200..=299 => true,
        _ => false,
    };
    if !settles {
        return None;
    }
    if answers_dialling_invite(call, leg_id, resp) {
        let offered = dialled_an_offer(call, leg_id);
        return Some(if offered { Part::Dialling } else { Part::Offer });
    }
    let leg = call::helpers::find_leg(call, leg_id)?;
    match resp.cseq().method() {
        Method::Invite if !reinvite_offered(leg, resp) => Some(Part::Offer),
        Method::Invite | Method::Update | Method::Prack => Some(Part::Answer(None)),
        _ => None,
    }
}

/// Whether the re-INVITE `resp` answers on `leg` made an offer.
fn reinvite_offered(leg: &Leg, resp: &SipResponse) -> bool {
    let cseq = i64::from(resp.cseq().seq());
    let sent = leg.dialogs.iter().filter_map(|d| d.sent_invite.as_ref());
    sent.filter(|sent| sent.outbound_cseq == cseq).all(|sent| sent.offered)
}
