//! What a re-INVITE that refreshes a session offers (RFC 4028 §7.4, ADR-0094):
//! the description the peer holds, which changes nothing at either end.

use call::{Call, DialogId};
use sip_message::Method;

use super::sdp_dialogs::dialog_session;
use super::sdp_role::{role, Role};
use super::sdp_session::{continue_crossing, Author, Crossing};
use super::{description_in, sdp, Rides};
use crate::config::SdpFormPolicy;
use crate::turn_notes::TurnNotes;

/// The description `leg_id`'s peer holds on its dialog `dialog`, as it left:
/// the far side of the last exchange completed there, else the offer of the
/// INVITE that dialled the leg. An offer it refused since is not the one.
pub(crate) fn held_by_peer(
    call: &Call,
    leg_id: &str,
    dialog: &DialogId,
    notes: &mut TurnNotes,
) -> Option<Vec<u8>> {
    let state = dialog_session(call, leg_id, Some(dialog))?;
    if let Some(held) = state.held_description.as_deref() {
        return Some(held.bytes.clone());
    }
    let dialled = call::helpers::find_leg(call, leg_id)?.dialled_sent()?;
    let invite = crate::stored_image::request_noted(&dialled.image, call, "refresh", notes)?;
    invite.sdp().map(<[u8]>::to_vec)
}

/// `held` ([`held_by_peer`]) as it leaves again on `leg_id`'s `dialog`: byte
/// for byte, the session's state untouched, where nothing left there after it.
/// Where an offer the peer refused did, it leaves under the version after that
/// offer's (RFC 3264 §8), the same otherwise. The media relay is told of
/// neither: `held` names it already.
pub(crate) fn offered_again(
    call: &mut Call,
    leg_id: &str,
    dialog: &DialogId,
    held: Vec<u8>,
    policy: &dyn SdpFormPolicy,
) -> Vec<u8> {
    let state = dialog_session(call, leg_id, Some(dialog));
    let last = state.and_then(|state| state.sent_description.as_deref());
    if last.is_some_and(|last| last.bytes == held) {
        return held;
    }
    let rides = Rides::Request { method: &Method::Invite, answers: None, from: None };
    let Role { carried, answers } = role(rides, None);
    let author = Author::Stack;
    let crossing =
        Crossing { dialog: Some(dialog), author, authored_on: None, wrote: None, carried, answers };
    let description = description_in(&held, Some(&sdp()), &[]);
    continue_crossing(call, leg_id, crossing, held, description, policy)
}
