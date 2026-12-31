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
use sip_message::{Method, SipMessage, SipRequest, SipResponse};

use super::heard::{answers_dialling_invite, dialled_an_offer};
use super::{anchor_of, facing, granted_in, AnchorSideId, EarlyKey, KeysRefused};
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
fn offer_refused_for(ctx: &RuleContext) -> Option<KeysRefused> {
    let req = ctx.request()?;
    req.to().tag()?;
    let anchor = granted_in(ctx.call.ext()).filter(|anchor| anchor.keys_sealed)?;
    let side = match ctx.direction {
        Direction::FromA => AnchorSideId::Caller,
        Direction::FromB => AnchorSideId::Callee,
    };
    let early = EarlyKey::new(ctx.source_leg_id, req.from().tag().unwrap_or_default());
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
/// be taken. `None` for any other message: an INVITE's or an UPDATE's offer
/// is refused by its rule, an unreliable provisional settles nothing, and an
/// answer already taken may arrive again past a later offer (RFC 3261
/// §13.2.2.4).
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
    let early = EarlyKey::new(leg_id, tag.unwrap_or_default());
    let side = facing(call, leg_id);
    let repeats = matches!(part, Part::Answer(_)) && anchor.restates_the_line(side, sdp);
    anchor.judged(side, Some(&early), part, sdp).err().filter(|_| !repeats)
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
