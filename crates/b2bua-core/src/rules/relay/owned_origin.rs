//! The origin this stack owns on a leg ([`LegOrigin::Owned`]): what the call
//! states of the policy, the identity the first description on a dialog
//! fixes, and the version each later one states (RFC 3264 §8, RFC 4566 §5.2).
//!
//! The policy rides the call record in the core slot [`ORIGIN_EXT`], written
//! when the call is created, so every node that serves the call owns the
//! origin alike; a call created under the author's origin carries no slot.
//! The origin a dialog last stated and the digest of the description it left
//! with live in the dialog's session state ([`call::DialogSdpSession::owned`]),
//! replicated with the call: a node that takes the call over continues the
//! version, never restarts it.

use call::{Call, Dialog, DialogId, DialogSdpSession, Leg, LegState, OwnedSent};
use serde::{Deserialize, Serialize};
use sip_message::header::{HeaderName, Uri};
use sip_message::origin_text::{apart_from_origin, under_origin_as_text};
use sip_message::{owned_origin, parse_origin_value, Bytes, DescriptionAt, SipRequest, SipStr};

use super::body::{description_in, media_type};
use super::sdp_dialogs::early_dialog_mut;
use super::sdp_session::{digest, leg_mut, leg_ref};
use crate::config::{LegOrigin, OriginAddress};
use crate::effects::{OutboundBody, OutboundSipEffect};

/// The core slot of a call's ext that states the origin this stack owns on
/// its legs: named with [`b2bua_sdk::service::CORE_SLOT_PREFIX`], so no
/// service's slice takes it, and written by no rule.
pub const ORIGIN_EXT: &str = "@origin";

/// The bits of a sess-id: a signed 64-bit integer holds it (RFC 3264 §5).
const SESSION_ID_MASK: u64 = (1 << 62) - 1;

/// The version of the first description on a dialog, below the 2^62 - 1
/// RFC 3264 §5 bounds it by.
const FIRST_VERSION: u64 = 1;

/// What the slot states.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Slot {
    username: String,
    /// The relay's address where the call is anchored.
    media: bool,
    /// The signalling address of a leg whose Contact names no host.
    local_ip: String,
}

/// `call` stating `policy`, the node's signalling address `local_ip`: the
/// slot under an owned origin, nothing under the author's.
pub fn state_leg_origin(call: &mut Call, policy: &LegOrigin, local_ip: &str) {
    let LegOrigin::Owned(owned) = policy else { return };
    let slot = Slot {
        username: owned.username.clone(),
        media: owned.address == OriginAddress::Media,
        local_ip: local_ip.to_string(),
    };
    if let Ok(value) = serde_json::to_value(&slot) {
        call::helpers::set_call_ext(call, ORIGIN_EXT, Some(value));
    }
}

fn slot_of(call: &Call) -> Option<Slot> {
    let value = call.ext.as_ref()?.get(ORIGIN_EXT)?;
    serde_json::from_value(value.clone()).ok()
}

/// The origin this stack owns on one dialog, as its first description
/// states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    username: String,
    session_id: u64,
    first_version: u64,
    address: String,
}

impl Owner {
    /// The `o=` value of the first description on the dialog.
    fn first(&self) -> String {
        owned_origin(&self.username, self.session_id, self.first_version, &self.address)
    }

    /// The owner of the origin on `leg`, a leg of `call` or one it dials,
    /// inside its dialog `dialog` (`None`: the leg's one dialog, or none
    /// yet); `None` where `call` states no owned origin. The sess-id derives
    /// from the leg's Call-ID and this stack's tag there (the dialog's, else
    /// the leg's), so two dialog-creating INVITEs on one Call-ID state two
    /// sessions, and the forks of one dialled leg share its INVITE's; the
    /// first version is [`FIRST_VERSION`].
    pub(super) fn of(call: &Call, leg: &Leg, dialog: Option<&DialogId>) -> Option<Self> {
        let slot = slot_of(call)?;
        let ours = dialog.map(|d| d.our_tag.as_str()).or(call::helpers::leg_own_tag(leg));
        let key = format!("{}\n{}", leg.call_id, ours.unwrap_or_default());
        let relay = slot.media.then(|| crate::anchor::relay_address_facing(call, &leg.leg_id));
        let address = relay
            .flatten()
            .map(|ip| ip.to_string())
            .or_else(|| contact_host(&leg.contact))
            .unwrap_or(slot.local_ip);
        Some(Self {
            username: slot.username,
            session_id: digest(&key) & SESSION_ID_MASK,
            first_version: FIRST_VERSION,
            address,
        })
    }
}

/// The host of `contact`, this stack's Contact URI on a leg, an IPv6
/// reference without its brackets.
fn contact_host(contact: &str) -> Option<String> {
    let uri = Uri::parse(&SipStr::owned(contact)).ok()?;
    let host = uri.host().trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| host.to_string())
}

/// `sdp`, a description leaving on a dialog whose session state is `state`,
/// under the origin `owner` owns there: the identity `state` holds, else
/// `owner`'s; the version `state` holds where `sdp`, apart from its `o=`
/// line, repeats what last left there, the one above where it differs, and
/// `owner`'s first where none left. The `o=` line is read as text, so a line
/// no reader accepts is replaced too, and a later session-level `o=` line is
/// removed. `state` records what leaves. `None` where `sdp` has no
/// session-level `o=` line.
pub(super) fn own(state: &mut DialogSdpSession, owner: &Owner, sdp: &[u8]) -> Option<Vec<u8>> {
    let digest = digest(&apart_from_origin(sdp)?);
    let origin = match &state.owned {
        Some(held) if held.digest == digest => held.origin.clone(),
        Some(held) => next_value(&held.origin).unwrap_or_else(|| held.origin.clone()),
        None => owner.first(),
    };
    let owned = under_origin_as_text(sdp, &origin)?;
    state.owned = Some(OwnedSent { origin, digest });
    Some(owned)
}

/// `sdp`, a body outside the offer/answer exchange (a failure final's or an
/// `OPTIONS` answer's capabilities, RFC 3261 §21.4.26, §11.2) leaving on a
/// dialog whose session state is `state`: under the origin the dialog last
/// stated, else `owner`'s first, its version as it stands. It is no step of
/// the session: `state` records nothing.
pub(super) fn current(state: &DialogSdpSession, owner: &Owner, sdp: &[u8]) -> Option<Vec<u8>> {
    let origin = state.owned.as_ref().map_or_else(|| owner.first(), |held| held.origin.clone());
    under_origin_as_text(sdp, &origin)
}

/// `body` with `rewrite` of the description `at` names in its place
/// ([`DescriptionAt::restated`]); `body` as it is where `rewrite` gives
/// nothing or the restatement is refused.
pub(super) fn spliced(
    body: Vec<u8>,
    at: &DescriptionAt,
    rewrite: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Vec<u8> {
    let Some(owned) = body.get(at.range()).and_then(rewrite) else { return body };
    at.restated(&body, &owned).unwrap_or(body)
}

/// Where `req` holds its session description, as its `Content-Type` and
/// `Content-Disposition` state ([`description_in`]).
fn request_description(req: &SipRequest) -> Option<DescriptionAt> {
    let content_type = req.raw(HeaderName::ContentType).next().and_then(media_type);
    description_in(req.body(), content_type.as_ref(), req.headers())
}

/// The `o=` value one version above `value`; `None` at the top version.
fn next_value(value: &str) -> Option<String> {
    let line = parse_origin_value(value)?.next_version_line()?;
    Some(line.strip_prefix("o=")?.to_string())
}

/// The INVITE `effect` dials on `leg`, a leg `call` dials, its description
/// under the origin this stack owns, `leg`'s session state recording it and
/// its record of the INVITE rebound to what leaves, so every copy a node
/// sends is the INVITE that left (RFC 3261 §17.1.1.2). Nothing where `call`
/// states no owned origin or the INVITE carries no description.
pub fn own_dialled_invite(call: &Call, leg: &mut Leg, effect: &mut OutboundSipEffect) {
    let OutboundBody::Request(req) = &effect.body else { return };
    let (Some(owner), Some(at)) = (Owner::of(call, leg, None), request_description(req)) else {
        return;
    };
    let mut state = leg.sdp_session.clone();
    let mut owned = false;
    let joined = spliced(req.body().to_vec(), &at, |sdp| {
        let out = own(&mut state, &owner, sdp);
        owned = out.is_some();
        out
    });
    if !owned {
        return;
    }
    if let Ok(dialled) = req.thaw().with_body(Bytes::from(joined)).freeze() {
        call::helpers::restate_leg_invite(leg, req.image(), dialled.image());
        effect.body = OutboundBody::Request(dialled);
        leg.sdp_session = state;
    }
}

/// `body`, sent on `leg_id`'s dialog `dialog` with its session description
/// at `description` without crossing the session seam (a description this
/// stack composes, as the answer of its own PRACK; one it relays in a dialog
/// the answer retired): under the origin this stack owns, the description
/// states the dialog's origin, the version kept on a repeat and one up on a
/// change, and the dialog's session state records it: the leg's for its
/// confirmed dialog, else the dialog's own, opened from the leg's where it
/// holds none. `body` as it is where `call` states no owned origin, or where
/// it carries no description.
pub fn own_on_dialog(
    call: &mut Call,
    leg_id: &str,
    dialog: &DialogId,
    body: Vec<u8>,
    description: Option<DescriptionAt>,
) -> Vec<u8> {
    let Some(at) = description else { return body };
    let caller = call.a_leg.leg_id == leg_id;
    let owner = leg_ref(call, leg_id).and_then(|leg| Owner::of(call, leg, Some(dialog)));
    let (Some(owner), Some(leg)) = (owner, leg_mut(call, leg_id)) else { return body };
    let confirmed = leg.dialogs.confirmed().is_some_and(|d| d.id() == *dialog);
    let state = if confirmed {
        &mut leg.sdp_session
    } else {
        let opening = leg.sdp_session.clone();
        let Some(held) = early_dialog_mut(leg, caller, dialog) else { return body };
        held.sdp_session.get_or_insert(opening)
    };
    spliced(body, &at, |sdp| own(state, &owner, sdp))
}

/// `body`, a description this stack composes on `leg`'s dialog `dialog`, a
/// dialog `call` holds apart from its legs while it releases it (a straggling
/// fork's, whose 2xx this stack ACKs): under the origin this stack owns, as
/// [`own_on_dialog`] states it, `dialog`'s own session state recording it,
/// opened from the leg's where it holds none.
pub fn own_on_released_dialog(
    call: &Call,
    leg: &Leg,
    dialog: &mut Dialog,
    body: Vec<u8>,
) -> Vec<u8> {
    let Some(owner) = Owner::of(call, leg, Some(&dialog.id())) else { return body };
    let state = dialog.sdp_session.get_or_insert_with(|| leg.sdp_session.clone());
    let whole = DescriptionAt::whole(body.len());
    spliced(body, &whole, |sdp| own(state, &owner, sdp))
}

/// The `o=` value a description this stack composes once `call` is released
/// states on `leg`'s dialog `dialog` (the answer to a 2xx no call holds any
/// more, which no record keeps): the origin this stack owns there one up,
/// else `None`.
pub fn next_owned_origin_on(leg: &Leg, dialog: &Dialog) -> Option<String> {
    let early = (leg.state() != LegState::Confirmed).then_some(dialog.sdp_session.as_ref());
    let state = early.flatten().unwrap_or(&leg.sdp_session);
    next_value(&state.owned.as_ref()?.origin)
}
