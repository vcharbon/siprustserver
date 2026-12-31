//! Which capability set the B2BUA advertises on each face of a call.
//!
//! The advertisement is call-scoped policy: the decision engine declares it in
//! `features.advertise_capabilities`, the declaration replicates with the call,
//! and every mint point reads the face it is emitting on through this module.
//!
//! Precedence at every mint point, most specific first: an explicit header
//! update carried on the message (a decision's `header_updates`, a firing
//! rule's own `Allow`/`Supported`) beats the call's declared set for that
//! message's kind on that face, which beats the face's declared set, which
//! beats the set RELAYED from the peer (RFC 3261 §16.6, [`relaying`]),
//! and where nothing was declared and nothing was received the face states
//! NO line. A re-INVITE the stack originates has no peer message to relay
//! from: its `Accept` is the declared one; else, on a leg it dialled, it
//! restates the one the dialling INVITE stated as it left, edits applied
//! ([`for_reinvite`]), and toward the originator it states none. An
//! advertisement is a claim about the UA that generates the message, here the
//! back-to-back UA (RFC 3261 §20.5, §20.37): it relays the peer's less the
//! methods this stack does not serve and the option tags it withholds
//! (`CapabilitySet::served`), and never widens or invents one; what a peer
//! left unsaid stays unsaid (ADR-0083). The one claim the
//! stack states on its own behalf is an extension it exercises itself: an
//! INVITE it originates under the `fake-prack` strategy offers `100rel`,
//! because the stack — not the originator — acknowledges the reliable
//! provisionals that offer solicits ([`offered_option_tags`]). It withholds
//! `100rel`, whoever stated it, where a reliable provisional would find no
//! party to acknowledge it: from every leg it originates under a strategy that
//! acknowledges none ([`withheld_by_strategy_in`]), from every leg dialled once
//! the originator holds her final ([`withheld_option_tags`]), and from an
//! INVITE that makes no offer, dialled or relayed in dialog toward either face,
//! whose author offered no `100rel` ([`solicits_no_reliable_provisional`]) or,
//! where it is dialled, made an offer the INVITE drops. The
//! node's own set (`B2buaConfig::node_capabilities`) is stated on every 200 it
//! answers to an OPTIONS, since that 200 describes this UA (RFC 3261 §11.2); on a relayed
//! one where `B2buaConfig::relayed_options_advertisement` names it, else that
//! 200 carries the answerer's lines as they came; and on nothing else it
//! relays. A
//! relayed value is not an explicit update and never outranks a declaration:
//! the messages that carry one, the relayed requests, drop it (see
//! [`declared_advert_headers`]).
//!
//! A declared set is stated on the INVITEs the stack mints or relays (the
//! dialled INVITE, a re-INVITE) and on the 2xx to an INVITE; a kind naming
//! any other message is left out where the call's features are folded
//! ([`can_advertise`], [`crate::rules::kinds_held`]), and so is a declared set
//! naming a method the stack refuses or an option tag it withholds
//! ([`unserved_in`]). A media leg is no exception: its INVITE states the
//! declared `Allow` and `Supported` (less `100rel` and `timer`), its requests
//! of other methods state none. That INVITE states no `Accept`, neither the
//! originator's nor a declared one, unless a header update states it
//! (`create_leg.rs`).
//!
//! Where a face's declared `Supported` lacks `timer`, a relayed re-INVITE or
//! UPDATE whose sender offers `timer` leaves with no `Session-Expires`
//! (`relay_request.rs`, RFC 4028 §7.1). No `timer` is added to a declared list
//! but on a leg the stack runs a session timer of its own on
//! ([`crate::session_timers`]).
//!
//! The halves resolve independently — an undeclared `Allow` is relayed while
//! a declared `Supported` narrows the option tags, a kind's `Supported` stands
//! beside the face's `Allow` — and an empty declared half advertises the empty
//! set rather than nothing.
//!
//! A DECLARED set is read through the token and media-range grammars, so
//! nothing it states can reach the wire as anything but option tags, methods
//! and media ranges. An explicit `header_updates`
//! line is not: it states its own bytes verbatim, and the decision layer owns
//! their well-formedness.

use call::features::{
    AdvertisedCapabilities, FeatureActivations, KindAdvertisement, RelayFirst18xStrategy,
};
use call::message_kind::MessageKind;
pub use call::message_kind::{Face, SentMessage};
use call::{Call, LegKind};
use lookup_map::LookupSet;
use sip_message::generators::CapabilitySet;
use sip_message::header::{AcceptRange, Allow, HeaderName, HeaderValue, Supported};
use sip_message::{SipHeader, SipRequest, SipStr};

/// The INVITE that creates a leg's dialog, as a declaration by kind reads it.
pub const DIALLED_INVITE: SentMessage<'static> = SentMessage::request("INVITE", true);

/// A re-INVITE, as a declaration by kind reads it.
pub const REINVITE: SentMessage<'static> = SentMessage::request("INVITE", false);

/// The set `features` DECLARE for `sent` on `face` — the face's own, each half
/// a kind naming `sent` states in its place — or `None` when they declare
/// none. The face is the granularity: a call with several originated legs (a
/// media leg plus a destination leg) has one originated face. A service that
/// owns a different default reads this and keeps its own value when nothing is
/// declared. An undeclared HALF carries no line of its own — on a relayed
/// message it is the peer's, on a minted one it is absent — so a declaration
/// narrows exactly what it names.
pub fn declared_in(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
) -> Option<CapabilitySet> {
    Some(typed(&declared_face(features, face, sent)?))
}

/// The advertisement headers `features` DECLARE for `sent`, a request relayed
/// in dialog on `face`, empty when they declare no half.
///
/// A relayed request carries the other peer's `Allow`/`Supported` through (RFC
/// 3261 §16.6); that copy would defeat a declared narrowing, so the relay drops
/// exactly these names — and leaves the transparent relay alone for a half
/// nothing declares. `Accept` is named on an INVITE alone, the one request the
/// generator states a declared `Accept` on: on any other method the peer's
/// line rides.
pub fn declared_advert_headers(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
) -> Vec<HeaderName> {
    let Some(declared) = declared_face(features, face, sent) else {
        return Vec::new();
    };
    let accept = declared.accept.is_some() && sent.method == "INVITE";
    [
        (HeaderName::Allow, declared.allow.is_some()),
        (HeaderName::Supported, declared.supported.is_some()),
        (HeaderName::Accept, accept),
    ]
    .into_iter()
    .filter_map(|(name, stated)| stated.then_some(name))
    .collect()
}

/// The declaration inside `features` for `sent` on `face`, if any.
fn declared_face(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
) -> Option<AdvertisedCapabilities> {
    features?.advertise_capabilities.as_ref()?.declared(face, sent)
}

/// True iff a mint point reads `kind`: it states a half, and its kind names,
/// on its face, an INVITE the stack mints or relays or a 2xx to one, the
/// messages a declared set is stated on.
pub fn can_advertise(kind: &KindAdvertisement) -> bool {
    let set = &kind.set;
    let states = set.allow.is_some() || set.supported.is_some() || set.accept.is_some();
    let read = match &kind.kind {
        MessageKind::Request(request) => request.names_invites(),
        MessageKind::Response { to, statuses } => to.names_invites() && statuses.names_a_success(),
    };
    states && read && kind.kind.can_be_sent(Some(kind.toward))
}

/// What `declared` states that the stack does not serve: the methods it
/// refuses and the option tags it withholds
/// ([`CapabilitySet::unserved`]). A declaration naming any is left out where
/// the call's features are folded ([`crate::rules::kinds_held`]).
pub fn unserved_in(declared: &AdvertisedCapabilities) -> Vec<String> {
    typed(declared).unserved()
}

/// The set the call DECLARED for `sent` on `face`, or `None` when it declared
/// none.
pub fn declared(call: &Call, face: Face, sent: SentMessage<'_>) -> Option<CapabilitySet> {
    declared_in(call.features.as_deref(), face, sent)
}

/// The set the B2BUA states of its own on `sent` on `face`, beside whatever
/// peer advertisement a message carries through: the declared one, else no
/// line at all.
pub fn advertised(call: &Call, face: Face, sent: SentMessage<'_>) -> CapabilitySet {
    declared(call, face, sent).unwrap_or_else(CapabilitySet::silent)
}

/// [`advertised`] on whichever face `leg_id` sits on.
pub fn for_leg(call: &Call, leg_id: &str, sent: SentMessage<'_>) -> CapabilitySet {
    advertised(call, Face::of_leg(leg_id), sent)
}

/// The set a re-INVITE the B2BUA originates on `leg_id` states, `creating`
/// being the INVITE that created the leg's dialog (the one the stack sent on a
/// leg it dialled, the originator's own on hers). `Allow` is the declared half,
/// else the one `creating` carried: a UA's method set holds for the dialog and
/// §13.2.1 asks an INVITE to state it. `Supported` is the declared half alone.
/// `Accept` (RFC 3261 §20.1) is the declared half, else the one the dialling
/// INVITE stated on a leg the stack dialled, so that peer reads one statement
/// of acceptable bodies over the dialog's life; toward the originator, none.
/// A re-INVITE that makes no offer (`offers` false) withholds `100rel`
/// ([`CapabilitySet::withholding`]), so its peer offers in the 2xx, whose ACK
/// carries the answer, never in a reliable provisional (RFC 3262 §3).
pub fn for_reinvite(
    call: &Call,
    leg_id: &str,
    creating: Option<&SipRequest>,
    offers: bool,
) -> CapabilitySet {
    let own = for_leg(call, leg_id, REINVITE);
    let own = if offers { own } else { own.withholding(&["100rel".to_string()]) };
    let carried = creating.map(|invite| CapabilitySet::relayed(invite.headers()).served());
    let allow = own.allow().cloned().or_else(|| carried.as_ref()?.allow().cloned());
    let accept = own.accept().map(<[_]>::to_vec).or_else(|| match Face::of_leg(leg_id) {
        Face::Originator => None,
        Face::Originated => carried.as_ref().and_then(|c| c.accept().map(<[_]>::to_vec)),
    });
    CapabilitySet::stating(allow, own.supported().cloned(), accept)
}

/// The set advertised on `face` for `sent`, a message that carries the peer's
/// own advertisement across the back-to-back UA, `received` being that peer's
/// header lines. Per half: a DECLARED half is the more specific statement and
/// stands; an undeclared half states what the peer advertised less what this
/// stack does not serve ([`CapabilitySet::served`]), and no line where the
/// peer advertised none or nothing served.
pub fn relaying_in(
    features: Option<&FeatureActivations>,
    face: Face,
    sent: SentMessage<'_>,
    received: &[SipHeader],
) -> CapabilitySet {
    let declared_set = declared_in(features, face, sent).unwrap_or_else(CapabilitySet::silent);
    let relayed = CapabilitySet::relayed(received).served();
    CapabilitySet::stating(
        declared_set.allow().or(relayed.allow()).cloned(),
        declared_set.supported().or(relayed.supported()).cloned(),
        declared_set.accept().or(relayed.accept()).map(<[_]>::to_vec),
    )
}

/// [`relaying_in`] for the set `call` declares.
pub fn relaying(
    call: &Call,
    face: Face,
    sent: SentMessage<'_>,
    received: &[SipHeader],
) -> CapabilitySet {
    relaying_in(call.features.as_deref(), face, sent, received)
}

/// [`relaying`] on whichever face `leg_id` sits on.
pub fn relaying_for_leg(
    call: &Call,
    leg_id: &str,
    sent: SentMessage<'_>,
    received: &[SipHeader],
) -> CapabilitySet {
    relaying(call, Face::of_leg(leg_id), sent, received)
}

/// The option tags the stack offers ON ITS OWN BEHALF on an INVITE it
/// originates toward a leg of `kind` (`None` reads as a destination leg):
/// under the `fake-prack` strategy the stack acknowledges a destination leg's
/// reliable provisionals itself, so that INVITE offers `100rel` (RFC 3262 §3)
/// whatever the originator advertised — an offer the originator never made is
/// not relayed back to it, and the strategy's own relay keeps its provisionals
/// unreliable. The strategy masks the provisionals of the originator's INVITE,
/// so only a leg dialled while that INVITE `awaits_final` takes the offer; a
/// leg dialled after it (a transfer target) has none to mask. A media leg's
/// provisionals belong to the service that dialled it and take no offer; every
/// other strategy offers nothing. The mint states these after every
/// advertisement and before the call-scoped withhold, so a withheld tag still
/// never rides.
pub fn offered_option_tags_in(
    features: Option<&FeatureActivations>,
    kind: Option<LegKind>,
    awaits_final: bool,
) -> Vec<String> {
    let destination = kind.unwrap_or(LegKind::Destination) == LegKind::Destination;
    let acknowledges_itself = features
        .and_then(|f| f.relay_first_18x_to_180.as_ref())
        .is_some_and(|f| f.strategy == RelayFirst18xStrategy::FakePrack);
    if destination && acknowledges_itself && awaits_final {
        vec!["100rel".to_string()]
    } else {
        Vec::new()
    }
}

/// [`offered_option_tags_in`] for the strategy `call` arms, as `call`'s
/// originator INVITE stands now.
pub fn offered_option_tags(call: &Call, kind: Option<LegKind>) -> Vec<String> {
    offered_option_tags_in(call.features.as_deref(), kind, call.a_leg.invite_final_sent().is_none())
}

/// The option tags the armed strategy WITHHOLDS from an INVITE the stack
/// originates toward a leg of `kind` (`None` reads as a destination leg),
/// `offers_sdp` being whether that INVITE carries an offer: a strategy that
/// keeps the originator's provisionals unreliable (`drop-sdp`, `keep-sdp`)
/// never relays a PRACK, so it solicits no reliable provisional (RFC 3262 §3)
/// from a destination leg — `100rel` is withheld whoever stated it, the
/// originator's relayed line or a declared set — and `fake-prack` withholds
/// it where the INVITE carries no offer, since the answer a reliable
/// provisional would then carry is one this stack cannot acknowledge. The
/// twin of [`offered_option_tags_in`]. `promote-pem-to-200` answers the
/// originator with a 200 of its own and absorbs the destination's, so the
/// destination's session interval reaches nobody who would refresh it: that
/// strategy withholds `timer` (RFC 4028 §7.1), and `100rel` where the INVITE
/// carries no offer, so the destination's offer comes unreliably and again in
/// its 2xx, whose ACK carries the originator's answer (RFC 3264 §4). An
/// originator requiring a tag the call withholds is answered 420 before any
/// leg is dialled ([`unserved_for_originator_in`]). The withhold outranks the
/// offer, and it applies on EVERY mint of the call — the initial route and each leg a
/// rule creates — so the call solicits the same reliability from each callee.
/// A media leg's provisionals belong to the service that dialled it: nothing
/// is withheld there.
pub fn withheld_by_strategy_in(
    features: Option<&FeatureActivations>,
    kind: Option<LegKind>,
    offers_sdp: bool,
) -> Vec<String> {
    let destination = kind.unwrap_or(LegKind::Destination) == LegKind::Destination;
    let withheld: &[&str] = match features.and_then(|f| f.relay_first_18x_to_180.as_ref()) {
        Some(f) => match f.strategy {
            RelayFirst18xStrategy::DropSdp | RelayFirst18xStrategy::KeepSdp => &["100rel"],
            RelayFirst18xStrategy::FakePrack if !offers_sdp => &["100rel"],
            RelayFirst18xStrategy::FakePrack => &[],
            RelayFirst18xStrategy::PromotePemTo200 if !offers_sdp => &["timer", "100rel"],
            RelayFirst18xStrategy::PromotePemTo200 => &["timer"],
        },
        None => &[],
    };
    if destination {
        withheld.iter().map(|tag| tag.to_string()).collect()
    } else {
        Vec::new()
    }
}

/// Whether an INVITE sent on behalf of the party that sent `authored`, making
/// an offer where `offers_sdp`, solicits no reliable provisional: it makes no
/// offer and `authored` offers no `100rel`. A peer's offer in a reliable
/// provisional is answered in the PRACK (RFC 3262 §5), and a party that offered
/// no `100rel` is shown none to PRACK (§3): the peer offers in its 2xx, whose
/// ACK carries that party's answer (RFC 3261 §13.2.1).
pub fn solicits_no_reliable_provisional(authored: &SipRequest, offers_sdp: bool) -> bool {
    !offers_sdp && !crate::rules::relay::offers_100rel(authored)
}

/// Every option tag withheld from the INVITE `call` originates toward a leg of
/// `kind` on behalf of the originator, whose own is `originator_invite`: the
/// call-scoped declaration (`features.withhold_option_tags`), the armed
/// strategy's own ([`withheld_by_strategy_in`]), toward a media leg `100rel` —
/// a media leg's provisionals are shown to no one, so none is invited reliably
/// (RFC 3262 §3) — and toward any leg `100rel` once she holds this stack's
/// final (a transfer target, a release reroute's replacement), her transaction
/// over and no provisional shown to her, a `100rel` she requires included; or
/// where the INVITE makes no offer (`offers_sdp` false) and no PRACK of hers
/// would answer one: she offered no `100rel`
/// ([`solicits_no_reliable_provisional`]), or her own INVITE made the offer
/// this one drops, which her PRACK takes as answered, unless she requires
/// `100rel`. One set: what `build_b_leg` narrows the assembled
/// `Supported`/`Require` lines by.
pub fn withheld_option_tags(
    call: &Call,
    kind: Option<LegKind>,
    originator_invite: &SipRequest,
    offers_sdp: bool,
) -> Vec<String> {
    let mut withheld = withheld_option_tags_in(call.features.as_deref(), kind, offers_sdp);
    let answered = call.a_leg.invite_final_sent().is_some();
    let drops_her_offer = !offers_sdp && crate::rules::relay::carries_sdp(originator_invite);
    let unacknowledged = answered
        || (drops_her_offer && !crate::rules::relay::requires_100rel(originator_invite))
        || solicits_no_reliable_provisional(originator_invite, offers_sdp);
    if unacknowledged && !withheld.iter().any(|t| t.eq_ignore_ascii_case("100rel")) {
        withheld.push("100rel".to_string());
    }
    withheld
}

/// The part of [`withheld_option_tags`] the call-scoped `features` decide.
pub fn withheld_option_tags_in(
    features: Option<&FeatureActivations>,
    kind: Option<LegKind>,
    offers_sdp: bool,
) -> Vec<String> {
    let mut withheld: Vec<String> =
        features.and_then(|f| f.withhold_option_tags.clone()).unwrap_or_default();
    let media = (kind == Some(LegKind::Media)).then(|| "100rel".to_string());
    for tag in withheld_by_strategy_in(features, kind, offers_sdp).into_iter().chain(media) {
        if !withheld.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
            withheld.push(tag);
        }
    }
    withheld
}

/// The option tags an originator's INVITE may not require of a call armed
/// with `features`, whatever INVITE it dials (RFC 3261 §8.2.2.3): every tag
/// the call withholds from the destination ([`withheld_option_tags_in`]), and
/// `100rel` under any 18x strategy, which shows the originator unreliable
/// provisionals of its own whatever the destination sends (RFC 3262 §3). The
/// offer moves only `100rel`, so the set is the same whether the INVITE offers
/// or not. Whether the destination is put the session timer the originator
/// requires is read off the INVITE built for it
/// (`sip_message::option_tags::unserved_on_relay`).
pub fn unserved_for_originator_in(features: Option<&FeatureActivations>) -> Vec<String> {
    let mut tags = withheld_option_tags_in(features, None, true);
    let armed = features.is_some_and(|f| f.relay_first_18x_to_180.is_some());
    let reliable = sip_message::option_tags::RELIABLE;
    if armed && !tags.iter().any(|t| t.eq_ignore_ascii_case(reliable)) {
        tags.push(reliable.to_string());
    }
    tags
}

/// [`unserved_for_originator_in`] for a route whose dial a service defers,
/// so no INVITE is built to read the session timer off: `timer` too where the
/// destination's face declares, for the dialled INVITE, a `Supported` without
/// it, which keeps the timer off that leg (RFC 4028 §7.1).
pub fn unserved_before_a_service_dials_in(features: Option<&FeatureActivations>) -> Vec<String> {
    use crate::rules::relay::TIMER;
    let face_lacks_timer = declared_face(features, Face::Originated, DIALLED_INVITE)
        .and_then(|declared| declared.supported)
        .is_some_and(|supported| !supported.iter().any(|t| t.eq_ignore_ascii_case(TIMER)));
    let mut tags = unserved_for_originator_in(features);
    if face_lacks_timer && !tags.iter().any(|t| t.eq_ignore_ascii_case(TIMER)) {
        tags.push(TIMER.to_string());
    }
    tags
}

/// A final to the originator's INVITE refused in the element's own name:
/// 4xx–6xx, less the 487 that reports the request's own termination (RFC 3261
/// §9.2, §15).
pub(crate) fn is_minted_failure(status: u16) -> bool {
    (400..700).contains(&status) && status != 487
}

/// Append `set`, the deployment's advertisement for a minted final, to
/// `extra`, each half only where neither `extra` nor the decision (`stated`)
/// names it.
pub(crate) fn stamp_own_advertisement(
    set: &CapabilitySet,
    stated: impl Fn(&HeaderName) -> bool,
    extra: &mut Vec<SipHeader>,
) {
    for (name, value) in set.lines() {
        if !stated(&name) && !extra.iter().any(|h| name.matches(&h.name)) {
            extra.push(SipHeader {
                name: SipStr::owned(name.as_wire_str()),
                value: SipStr::owned(&value),
            });
        }
    }
}

/// Read the replicated token lists into the typed value the SIP layer stamps.
/// A half the declaration omits is unstated; a half it states EMPTY advertises
/// the empty set. Tokens that are not RFC 3261 §25.1 `token`s are dropped by
/// the typed set, so nothing a decision states can reach the wire as anything
/// but option tags; an `Accept` entry that is not a media range (§20.1) is
/// dropped, and a repeat is stated once.
fn typed(declared: &AdvertisedCapabilities) -> CapabilitySet {
    CapabilitySet::stating(
        declared.allow.as_ref().map(|tokens| Allow::of(tokens.iter().map(String::as_str))),
        declared.supported.as_ref().map(|tokens| Supported::of(tokens.iter().map(String::as_str))),
        declared.accept.as_ref().map(|ranges| media_ranges(ranges)),
    )
}

fn media_ranges(declared: &[String]) -> Vec<AcceptRange> {
    let mut ranges: Vec<AcceptRange> = Vec::new();
    let mut stated: LookupSet<String> = LookupSet::new();
    for text in declared {
        let Ok(range) = AcceptRange::parse(&SipStr::owned(text)) else { continue };
        if stated.insert(range.to_wire().to_ascii_lowercase()) {
            ranges.push(range);
        }
    }
    ranges
}

#[cfg(test)]
mod tests;
