//! What refreshes a session without changing it (RFC 4028 §7.4, ADR-0094): the
//! description the peer holds, offered again in this stack's re-INVITE or given
//! in answer to an offer of the peer's that changes nothing ([`changes_nothing`]).

use call::{Call, DialogId, RequestRecord};
use sip_message::{answers_as_it_stands, Method};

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
    let rides = Rides::Request { method: &Method::Invite, answers: None, from: None };
    leaves_again(call, (leg_id, dialog), held, role(rides, None), policy)
}

/// [`offered_again`] in a 2xx to `asked`, the request relayed from `leg_id`'s
/// `dialog`, whose offer `held` answers.
pub(crate) fn answered_again(
    call: &mut Call,
    (leg_id, dialog): (&str, &DialogId),
    asked: &RequestRecord,
    held: Vec<u8>,
    policy: &dyn SdpFormPolicy,
) -> Vec<u8> {
    let rides = Rides::RelayedResponse { record: asked, status: 200, answered_on: dialog };
    leaves_again(call, (leg_id, dialog), held, role(rides, None), policy)
}

fn leaves_again(
    call: &mut Call,
    (leg_id, dialog): (&str, &DialogId),
    held: Vec<u8>,
    Role { carried, answers }: Role<'_>,
    policy: &dyn SdpFormPolicy,
) -> Vec<u8> {
    let state = dialog_session(call, leg_id, Some(dialog));
    let last = state.and_then(|state| state.sent_description.as_deref());
    if last.is_some_and(|last| last.bytes == held) {
        return held;
    }
    let author = Author::Stack;
    let crossing =
        Crossing { dialog: Some(dialog), author, authored_on: None, wrote: None, carried, answers };
    let description = description_in(&held, Some(&sdp()), &[]);
    continue_crossing(call, leg_id, crossing, held, description, policy)
}

/// Whether the offer `asked` relayed from one leg to `(leg_id, dialog)` changes
/// nothing at either end: its streams left in their places, it describes the
/// media the peer there holds ([`sip_message::sdp_media_equivalent`]), and
/// `held`, what its sender holds, answers it as it stands
/// ([`answers_as_it_stands`]). The three are of two legs: where a side is
/// secured they are compared in the clear, the keys being
/// [`crate::anchor::offer_moves_nothing`]'s to compare.
pub(crate) fn changes_nothing(
    call: &Call,
    (leg_id, dialog): (&str, &DialogId),
    asked: &RequestRecord,
    held: &[u8],
    notes: &mut TurnNotes,
) -> bool {
    let in_place = asked
        .offer_crossed
        .as_deref()
        .is_some_and(|crossed| crossed.order.iter().zip(0..).all(|(to, at)| *to == Some(at)));
    let sent = asked.sent.as_ref().filter(|_| in_place);
    let sent = sent.and_then(|sent| {
        crate::stored_image::request_noted(&sent.image, call, "refresh taken here", notes)
    });
    let Some(offer) = sent.as_ref().and_then(|request| request.sdp()) else { return false };
    let Some(theirs) = held_by_peer(call, leg_id, dialog, notes) else { return false };
    let clear = |sdp| crate::anchor::in_the_clear(call.ext.as_ref(), sdp);
    let offer = clear(offer);
    sip_message::sdp_media_equivalent(&offer, &clear(&theirs))
        && answers_as_it_stands(&offer, &clear(held))
}

#[cfg(test)]
#[path = "refresh_offer_tests.rs"]
mod tests;
