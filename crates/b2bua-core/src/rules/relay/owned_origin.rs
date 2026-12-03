//! The origin this stack owns on a leg ([`LegOrigin::Owned`]): what the call
//! states of the policy, the identity the first description on a dialog
//! fixes, and the version each later one states (RFC 3264 §8, RFC 4566 §5.2).
//!
//! The policy rides the call record in the core slot [`ORIGIN_EXT`], written
//! when the call is created, so every node that serves the call owns the
//! origin alike; a call created under the author's origin carries no slot.
//! The origin a dialog last stated and the digest of the description it left
//! with live in the dialog's session state ([`call::LegSdpSession::owned`]),
//! replicated with the call: a node that takes the call over continues the
//! version, never restarts it.

use call::{Call, Dialog, DialogId, Leg, LegSdpSession, LegState, OwnedSent};
use serde::{Deserialize, Serialize};
use sip_message::header::Uri;
use sip_message::{owned_origin, parse_origin, under_origin, Bytes, SipStr};

use std::ops::Range;

use super::sdp_dialogs::early_dialog_mut;
use super::sdp_session::{digest, leg_mut, leg_ref, origin_of};
use crate::config::{LegOrigin, OriginAddress};
use crate::effects::{OutboundBody, OutboundSipEffect};

/// The core slot of a call's ext that states the origin this stack owns on
/// its legs: named with [`b2bua_sdk::service::CORE_SLOT_PREFIX`], so no
/// service's slice takes it, and written by no rule.
pub const ORIGIN_EXT: &str = "@origin";

/// The bits of a sess-id: a signed 64-bit integer holds it (RFC 3264 §5).
/// The first version, a CSeq number, lies below 2^32, far below the 2^62 - 1
/// §5 bounds it by.
const SESSION_ID_MASK: u64 = (1 << 62) - 1;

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
    /// The owner of the origin on `leg`, a leg of `call` or one it dials,
    /// inside its dialog `dialog` (`None`: the leg's one dialog, or none
    /// yet); `None` where `call` states no owned origin. The sess-id derives
    /// from the leg's Call-ID, and on the caller's leg from this stack's tag
    /// too; the first version is the CSeq number of the caller's INVITE.
    pub(super) fn of(call: &Call, leg: &Leg, dialog: Option<&DialogId>) -> Option<Self> {
        let slot = slot_of(call)?;
        let key = match call.a_leg.leg_id == leg.leg_id {
            true => {
                let ours = dialog.map(|d| d.our_tag.as_str()).or(leg.own_tag.as_deref());
                format!("{}\n{}", leg.call_id, ours.unwrap_or_default())
            }
            false => leg.call_id.clone(),
        };
        let relay = slot.media.then(|| crate::anchor::relay_address_facing(call, &leg.leg_id));
        let address = relay
            .flatten()
            .map(|ip| ip.to_string())
            .or_else(|| contact_host(&leg.contact))
            .unwrap_or(slot.local_ip);
        Some(Self {
            username: slot.username,
            session_id: digest(&key) & SESSION_ID_MASK,
            first_version: u64::from(call.a_leg_invite.cseq),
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
/// `owner`'s first where none left. `state` records what leaves. `None` where
/// `sdp` has no readable `o=` line.
pub(super) fn own(state: &mut LegSdpSession, owner: &Owner, sdp: &[u8]) -> Option<Vec<u8>> {
    let digest = digest(&parse_origin(sdp)?.body_excluding_origin);
    let origin = match &state.owned {
        Some(held) if held.digest == digest => held.origin.clone(),
        Some(held) => next_value(&held.origin).unwrap_or_else(|| held.origin.clone()),
        None => {
            owned_origin(&owner.username, owner.session_id, owner.first_version, &owner.address)
        }
    };
    let owned = under_origin(sdp, &origin)?;
    state.owned = Some(OwnedSent { origin, digest });
    Some(owned)
}

/// The `o=` value one version above `value`; `None` at the top version.
fn next_value(value: &str) -> Option<String> {
    let line = origin_of(value)?.next_version_line()?;
    Some(line.strip_prefix("o=")?.to_string())
}

/// The INVITE `effect` dials on `leg`, a leg `call` dials, its description
/// under the origin this stack owns, `leg`'s session state recording it and
/// its record of the INVITE rebound to what leaves, so every copy a node
/// sends is the INVITE that left (RFC 3261 §17.1.1.2). Nothing where `call`
/// states no owned origin or the INVITE carries no description.
pub fn own_dialled_invite(call: &Call, leg: &mut Leg, effect: &mut OutboundSipEffect) {
    let OutboundBody::Request(req) = &effect.body else { return };
    let (Some(owner), Some(range)) = (Owner::of(call, leg, None), req.sdp_range()) else {
        return;
    };
    let body = req.body();
    let mut state = leg.sdp_session.clone();
    let Some(owned) = body.get(range.clone()).and_then(|sdp| own(&mut state, &owner, sdp)) else {
        return;
    };
    let mut joined = Vec::with_capacity(body.len().saturating_sub(range.len()) + owned.len());
    joined.extend(body.iter().take(range.start));
    joined.extend_from_slice(&owned);
    joined.extend(body.iter().skip(range.end));
    if let Ok(dialled) = req.thaw().with_body(Bytes::from(joined)).freeze() {
        call::helpers::restate_leg_invite(leg, req.image(), dialled.image());
        effect.body = OutboundBody::Request(dialled);
        leg.sdp_session = state;
    }
}

/// `body`, relayed on `leg_id`'s retired dialog `dialog` with its session
/// description at `description`: under the origin this stack owns, that
/// description states the origin the dialog stated, the version kept on a
/// repeat and one up on a change, and the dialog's own session state
/// records it. A
/// retired dialog's description moves no other state. `body` as it is where
/// `call` states no owned origin, or where it carries no description.
pub fn own_on_retired(
    call: &mut Call,
    leg_id: &str,
    dialog: &DialogId,
    body: Vec<u8>,
    description: Option<Range<usize>>,
) -> Vec<u8> {
    let Some(range) = description else { return body };
    let caller = call.a_leg.leg_id == leg_id;
    let owner = leg_ref(call, leg_id).and_then(|leg| Owner::of(call, leg, Some(dialog)));
    let (Some(owner), Some(leg)) = (owner, leg_mut(call, leg_id)) else { return body };
    let Some(held) = early_dialog_mut(leg, caller, dialog) else { return body };
    let state = held.sdp_session.get_or_insert_with(LegSdpSession::default);
    let Some(owned) = body.get(range.clone()).and_then(|sdp| own(state, &owner, sdp)) else {
        return body;
    };
    let mut joined = Vec::with_capacity(body.len().saturating_sub(range.len()) + owned.len());
    joined.extend(body.iter().take(range.start));
    joined.extend_from_slice(&owned);
    joined.extend(body.iter().skip(range.end));
    joined
}

/// The `o=` value a description this stack composes and sends on `leg`'s
/// dialog `dialog` without crossing the session seam states (an ACK of a
/// straggling fork's 2xx, the answer to a 2xx once the call is released):
/// the origin this stack owns there one up, else `None`.
pub fn next_owned_origin_on(leg: &Leg, dialog: &Dialog) -> Option<String> {
    let early = (leg.state() != LegState::Confirmed).then_some(dialog.sdp_session.as_ref());
    let state = early.flatten().unwrap_or(&leg.sdp_session);
    next_value(&state.owned.as_ref()?.origin)
}
