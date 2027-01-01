//! The media relay anchor's hooks in a build without the `media` feature: no
//! call carries an anchor, and each hook leaves what it is handed as it is.
//! Each function stands in for its namesake of the feature's `anchor` module,
//! so the engine reaches either through one path.

use call::{Call, DialogId};
use sip_message::{SipRequest, SipResponse};

use crate::effects::{HandlerEffects, OutboundSipEffect};
use crate::rules::relay::{Author, Carried, Leaving, Part, UnreadableAddress};

/// `leaving`, as handed.
pub(crate) fn anchor_on_leg(
    _call: &mut Call,
    _leg_id: &str,
    _dialog: Option<&DialogId>,
    _author: Author<'_>,
    _stands: (Carried, Part<'_>),
    leaving: Leaving,
) -> Leaving {
    leaving
}

/// None is: no side is secured without the feature.
pub(crate) fn is_secured(_call: &Call) -> bool {
    false
}

/// `leaving`, as handed.
pub(crate) fn anchor_from_retired(
    _call: &mut Call,
    _leg_id: &str,
    _dialog: &DialogId,
    _author: Author<'_>,
    _stands: (Carried, Part<'_>),
    leaving: Leaving,
) -> Leaving {
    leaving
}

/// Leaves the dialled INVITE, its leg and the call as they are.
pub(crate) fn anchor_dialled_invite(
    _call: &mut Call,
    _leg: &mut call::Leg,
    _by: Option<Author<'_>>,
    _effect: &mut OutboundSipEffect,
) -> Result<(), UnreadableAddress> {
    Ok(())
}

/// None is: no side is secured without the feature.
pub(crate) fn dial_refused(_call: &Call) -> bool {
    false
}

/// None is: no side is secured without the feature.
pub(crate) fn offer_refused_for(_ctx: &b2bua_sdk::model::RuleContext) -> Option<KeysRefused> {
    None
}

/// No description is refused for its keys without the feature.
pub(crate) enum KeysRefused {}

impl KeysRefused {
    pub(crate) fn reason(self) -> String {
        match self {}
    }
}

/// `call` left as `cross` makes it, and what `cross` returns: no call holds
/// an anchor without the feature, so a previewed answer has no held offer
/// or side to keep as it was.
pub(crate) fn previewing<R>(call: &mut Call, cross: impl FnOnce(&mut Call) -> R) -> R {
    cross(call)
}

/// `sdp`, as handed.
pub(crate) fn in_the_clear<'a>(
    _ext: Option<&call::ExtMap>,
    sdp: &'a [u8],
) -> std::borrow::Cow<'a, [u8]> {
    std::borrow::Cow::Borrowed(sdp)
}

/// No relay address: no call carries a grant.
pub(crate) fn relay_address_facing(_call: &Call, _leg_id: &str) -> Option<std::net::IpAddr> {
    None
}

/// Leaves the call as it is.
pub(crate) fn exchange_opened(_call: &mut Call) {}

/// Leaves the call as it is.
pub(crate) fn offer_refused(_call: &mut Call, _leg_id: &str) {}

/// True: no call carries an anchor, so an offer shows all it moves.
pub(crate) fn offer_moves_nothing(_call: &Call, _leg_id: &str) -> bool {
    true
}

/// Leaves the call as it is.
pub(crate) fn refresh_answered(_call: &mut Call, _leg_id: &str, _resp: &SipResponse) {}

/// `held` as it stands: no side is secured.
pub(crate) fn answering(_call: &Call, _leg_id: &str, held: Vec<u8>) -> Vec<u8> {
    held
}

/// Leaves the call and its effects as they are.
pub(crate) fn state_far_addresses(_call: &mut Call, _effects: &mut HandlerEffects) {}

/// Leaves the call and its effects as they are.
pub(crate) fn callee_responded(
    _call: &mut Call,
    _effects: &mut HandlerEffects,
    _leg_id: &str,
    _resp: &SipResponse,
) {
}

/// Leaves the call as it is.
pub(crate) fn callee_responded_inside(_call: &mut Call, _leg_id: &str, _resp: &SipResponse) {}

/// Leaves the call as it is.
pub(crate) fn callee_requested(
    _call: &mut Call,
    _leg_id: &str,
    _req: &SipRequest,
    _outbound: &[OutboundSipEffect],
) {
}

/// No rule: no call holds a relay session without the feature.
pub(crate) fn session_gone_rules() -> Vec<b2bua_sdk::model::RuleDefinition> {
    Vec::new()
}

/// No rule: no call holds a relay session without the feature.
pub(crate) fn foreign_family_rules() -> Vec<b2bua_sdk::model::RuleDefinition> {
    Vec::new()
}

/// No rule: no side is secured without the feature.
pub(crate) fn unsecured_offer_rules() -> Vec<b2bua_sdk::model::RuleDefinition> {
    Vec::new()
}
