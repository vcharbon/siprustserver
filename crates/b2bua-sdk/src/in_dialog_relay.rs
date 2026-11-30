//! What an in-dialog request carries across the back-to-back UA (RFC 3261
//! §16.6), and the advertisement the stack states on an in-dialog request
//! toward a leg: the one rule the core's relay, the requests the stack sends
//! on its own and a service relaying a request it held all apply, so a
//! request relayed later reads as one relayed at once.

use call::message_kind::{Face, SentMessage};
use call::{Leg, LegKind};
use sip_message::generators::{self, CapabilitySet, RelayScope};
use sip_message::header::{HeaderValue, Supported};
use sip_message::parser::read_stored;
use sip_message::{Method, SipHeader, SipMessage, SipRequest, SipStr};

use crate::declared_advertisement::{declared_set, halves};
use crate::rule_call::RuleCall;

/// The option tag naming the session timer (RFC 4028 §3).
const TIMER: &str = "timer";

/// The advertisement the stack states on an in-dialog request of `method`
/// toward `leg_id`, or `None` where it states none of its own: the set the
/// call declares for that request on the leg's face ([`declared_set`]); none
/// toward a media leg, which answers the service that dialled it; and, toward
/// a leg that takes part in the originator's session timer
/// ([`takes_part_in_session_timer`]), `timer` in a declared `Supported`, an
/// extension the stack exercises on that dialog itself, so that a declared
/// list never withdraws a running session timer.
pub fn stated_toward(call: RuleCall<'_>, leg_id: &str, method: &str) -> Option<CapabilitySet> {
    let leg = call::helpers::find_leg(call.0, leg_id)?;
    if call::helpers::leg_kind(leg) == LegKind::Media {
        return None;
    }
    let sent = SentMessage::request(method, false);
    let set = declared_set(call.features(), Face::of_leg(leg_id), sent)?;
    if set.supported().is_some() && takes_part_in_session_timer(call, leg) {
        Some(set.with_option_tag(TIMER))
    } else {
        Some(set)
    }
}

/// Whether `leg` takes part in the originator's session timer (RFC 4028):
/// the originator's own leg where her INVITE offered the timer (§7.1: a UAC
/// that supports it lists `timer` in each request it sends); a leg the stack
/// dialled where the INVITE it dialled the leg with offered it, as the leg's
/// record keeps that INVITE: the stack offers the timer only to a leg it
/// dials into the originator's timer ([`Leg::in_session_timer`]).
pub fn takes_part_in_session_timer(call: RuleCall<'_>, leg: &Leg) -> bool {
    if leg.leg_id == call.a_leg().leg_id {
        return call.a_leg_invite().headers.iter().any(offers_the_timer);
    }
    let dialled = leg.dialled_sent().map(|sent| read_stored(&sent.image));
    matches!(dialled, Some(Ok(SipMessage::Request(invite)))
        if generators::offers_session_timer(invite.headers()))
}

fn offers_the_timer(line: &call::SipHeader) -> bool {
    sip_message::HeaderName::Supported.matches(&line.name)
        && Supported::parse(&SipStr::owned(&line.value)).is_ok_and(|set| set.contains(TIMER))
}

/// The lines of the received in-dialog request `req` that ride its relay
/// toward `target_leg` of `call`: every header it carries that this stack does
/// not own, under `scope` ([`generators::relayable_request_headers`]), but the
/// advertisement headers RFC 3261 §20 Tables 2 and 3 mark not applicable to
/// the method ([`generators::admitted_on`]), with each half the stack states
/// toward that leg ([`stated_toward`]) in place of the sender's line
/// ([`restating`]). A relayed REFER keeps its `Refer-To` / `Referred-By` and a
/// relayed NOTIFY its `Event` / `Subscription-State`: the generator states
/// those only for a NOTIFY this stack originates. The received `RAck` stays
/// behind: the generator states the target leg's (RFC 3262 §7.2). A re-INVITE
/// or UPDATE keeps the session-timer demand of its `Require` (RFC 4028 §7.1).
pub fn relayed_request_lines(
    req: &SipRequest,
    call: RuleCall<'_>,
    target_leg: &str,
    scope: RelayScope<'_>,
) -> Vec<SipHeader> {
    let mut lines = generators::relayable_request_headers(req, scope);
    lines.retain(|h| generators::admitted_on(h.name.as_str(), req.method()));
    let stated = stated_toward(call, target_leg, req.method().as_str());
    restating(stated.as_ref(), req.method(), &mut lines);
    lines
}

/// `carried`, the lines a request of `method` carries, with each half `stated`
/// states in place of the carried line: `stated`'s line where the method
/// admits the header ([`generators::admitted_on`]), none where it does not.
/// `None` leaves `carried` as it is.
pub fn restating(stated: Option<&CapabilitySet>, method: &Method, carried: &mut Vec<SipHeader>) {
    let Some(set) = stated else { return };
    let named = halves(set);
    carried.retain(|h| !named.iter().any(|name| name.matches(&h.name)));
    for (name, value) in set.lines() {
        if generators::admitted_on(name.as_wire_str(), method) {
            carried.push(SipHeader {
                name: SipStr::owned(name.as_wire_str()),
                value: SipStr::owned(&value),
            });
        }
    }
}
