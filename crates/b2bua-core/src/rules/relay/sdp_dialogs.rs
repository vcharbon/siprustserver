//! Each dialog's session state (RFC 3264 §8 per dialog, RFC 3261 §12.1.2):
//! an early dialog keeps its own until one confirms and hands it to its leg,
//! the others still keeping theirs (the leg's facts, [`call::LegSdpFacts`], are
//! the leg's whatever dialog a description crosses), and a description the
//! stack composes inside a dialog continues the session the stack stated there,
//! or opens the dialog's session where it stated none.

use call::{Call, Dialog, DialogId, DialogSdpSession, Leg};
use sip_message::Method;

use super::owned_origin::next_owned_origin_on;
use super::sdp_role::Rides;
use super::sdp_session::{continue_on_leg, leg_mut, leg_ref, Author, Leaving};
use crate::config::SdpFormPolicy;

/// The early dialog `id` of `leg`: on the caller's leg (`caller`) by this
/// stack's tag, its early dialogs sharing the caller's; on a leg this stack
/// dialled by the peer's.
pub(super) fn early_dialog_mut<'a>(
    leg: &'a mut Leg,
    caller: bool,
    id: &DialogId,
) -> Option<&'a mut Dialog> {
    if caller {
        leg.dialogs.by_tags_mut(&id.our_tag, &id.peer_tag)
    } else {
        call::helpers::callee_dialog_mut(leg, &id.peer_tag)
    }
}

/// [`early_dialog_mut`], read only.
fn early_dialog<'a>(leg: &'a Leg, caller: bool, id: &DialogId) -> Option<&'a Dialog> {
    if caller {
        leg.dialogs.by_tags(&id.our_tag, &id.peer_tag)
    } else {
        call::helpers::callee_dialog(leg, &id.peer_tag)
    }
}

/// The dialog `id` names (`None`: the leg's one dialog) where it holds a
/// session state of its own: an early dialog, or one beside the confirmed one
/// (a fork that lost). `None` where the leg's own state applies, the confirmed
/// dialog's included.
fn holding_own<'a>(leg: &Leg, caller: bool, id: Option<&'a DialogId>) -> Option<&'a DialogId> {
    let id = id?;
    early_dialog(leg, caller, id)?.sdp_session.is_some().then_some(id)
}

/// The session state `leg_id`'s dialog `id` carries (`None`: the leg's one
/// dialog): that dialog's own where it holds one, the leg's own otherwise.
pub(super) fn dialog_session<'a>(
    call: &'a Call,
    leg_id: &str,
    id: Option<&DialogId>,
) -> Option<&'a DialogSdpSession> {
    let caller = call.a_leg.leg_id == leg_id;
    let leg = leg_ref(call, leg_id)?;
    match holding_own(leg, caller, id) {
        Some(id) => early_dialog(leg, caller, id)?.sdp_session.as_ref(),
        None => Some(&leg.sdp_session),
    }
}

/// Whether the caller was sent, on her dialog `id`, a session description
/// whose session is not `b_leg_id`'s peer's.
pub fn described_by_another(call: &Call, id: &DialogId, b_leg_id: &str) -> bool {
    dialog_session(call, &call.a_leg.leg_id, Some(id)).is_some_and(|session| {
        session.sent_origin.is_some() && session.session_author.as_deref() != Some(b_leg_id)
    })
}

/// [`described_by_another`], the last description sent there other than `sdp`.
pub fn holds_anothers_other(call: &Call, id: &DialogId, b_leg_id: &str, sdp: &[u8]) -> bool {
    let session = dialog_session(call, &call.a_leg.leg_id, Some(id));
    let sent = session.and_then(|s| s.sent_description.as_deref());
    described_by_another(call, id, b_leg_id) && sent.is_none_or(|sent| sent.bytes != sdp)
}

/// [`dialog_session`], to change.
pub(super) fn dialog_session_mut<'a>(
    call: &'a mut Call,
    leg_id: &str,
    id: Option<&DialogId>,
) -> Option<&'a mut DialogSdpSession> {
    let caller = call.a_leg.leg_id == leg_id;
    let leg = leg_mut(call, leg_id)?;
    match holding_own(leg, caller, id) {
        Some(id) => early_dialog_mut(leg, caller, id)?.sdp_session.as_mut(),
        None => Some(&mut leg.sdp_session),
    }
}

/// Gives dialog `id` of leg `leg_id` a session state of its own as a
/// description first crosses it: a copy of the leg's own, the opening state
/// while the leg is unconfirmed. Once it is confirmed, only a dialog whose
/// opening INVITE offered nothing, or a fork first heard since, is without one
/// ([`adopt_dialog`]): it starts from the confirmed dialog's state, and what
/// crosses it moves nothing there. Nothing for the confirmed
/// dialog, whose state is the leg's, for no such dialog, or for one that holds
/// a state already.
pub(super) fn start_early_session(call: &mut Call, leg_id: &str, id: &DialogId) {
    let caller = call.a_leg.leg_id == leg_id;
    let Some(leg) = leg_mut(call, leg_id) else { return };
    let confirmed = leg.dialogs.confirmed().map(Dialog::id);
    let unstarted = early_dialog(leg, caller, id)
        .is_some_and(|d| d.sdp_session.is_none() && confirmed != Some(d.id()));
    if !unstarted {
        return;
    }
    let opening = leg.sdp_session.clone();
    if let Some(dialog) = early_dialog_mut(leg, caller, id) {
        dialog.sdp_session = Some(opening);
    }
}

/// The session state the early dialog with peer tag `peer_tag` carries, handed
/// to `leg` as that dialog confirms it; nothing where the dialog carries the
/// opening state. The leg's facts ([`call::LegSdpFacts`]) stay as they are:
/// the restatements the retired forks carried remain the call's.
pub fn adopt_confirmed_dialog(leg: &mut Leg, peer_tag: &str) {
    let id = DialogId { our_tag: String::new(), peer_tag: peer_tag.to_string() };
    adopt_dialog(leg, false, &id);
}

/// [`adopt_confirmed_dialog`] for the caller's leg: the caller-facing dialog
/// under this stack's tag `our_tag` is the one the answer confirmed.
pub fn adopt_answered_caller_dialog(leg: &mut Leg, our_tag: &str, caller_tag: &str) {
    let id = DialogId { our_tag: our_tag.to_string(), peer_tag: caller_tag.to_string() };
    adopt_dialog(leg, true, &id);
}

/// Hands `leg` the session state of its dialog `id`, the one that confirms.
/// Every other dialog nothing crossed keeps as its own the description the
/// opening INVITE carried, the leg's state being the confirmed dialog's from
/// now on. One that INVITE offered nothing holds none, and what the stack
/// composes there continues the leg's session ([`start_early_session`]): under
/// an owned origin the forks of one dialled leg share its identity, so no
/// version of it states two descriptions.
fn adopt_dialog(leg: &mut Leg, caller: bool, id: &DialogId) {
    let Some(confirmed) = early_dialog_mut(leg, caller, id) else { return };
    let (confirmed, own) = (confirmed.id(), confirmed.sdp_session.take());
    if leg.has_stated_session() {
        let opening = &leg.sdp_session;
        for sibling in leg.dialogs.iter_mut().filter(|d| d.id() != confirmed) {
            sibling.sdp_session.get_or_insert_with(|| opening.clone());
        }
    }
    if let Some(own) = own {
        leg.sdp_session = own;
    }
}

/// The `o=` value of the next version of the session `leg`'s dialog whose
/// remote tag is `remote_tag` carries: the last one this stack stated there,
/// one up. `None` where the stack stated none there, or the version has no
/// next one.
pub fn next_origin_in_dialog(leg: &Leg, remote_tag: &str) -> Option<String> {
    match call::helpers::callee_dialog(leg, remote_tag) {
        Some(dialog) => next_origin_on(leg, dialog),
        None => next_version(&leg.sdp_session),
    }
}

/// [`next_origin_in_dialog`] for `dialog`, the dialog of `leg` a message
/// names, on either side of the call (`session_of`).
pub fn next_origin_on(leg: &Leg, dialog: &Dialog) -> Option<String> {
    next_version(session_of(leg, dialog))
}

/// The session state `dialog` of `leg` carries, `leg` confirmed or not: its
/// own where it holds one, the leg's otherwise.
pub(super) fn session_of<'a>(leg: &'a Leg, dialog: &'a Dialog) -> &'a DialogSdpSession {
    dialog.sdp_session.as_ref().unwrap_or(&leg.sdp_session)
}

/// For each re-INVITE `call` sent and holds on a dialog of its legs, the
/// branch of its client transaction and the origin an answer composed for
/// its 2xx once the call is released states: the one this stack owns there
/// one up ([`next_owned_origin_on`]), else [`next_origin_on`] that dialog. A
/// dialling INVITE's record names no transaction, its dialog holding no
/// session of this stack's yet.
pub fn sent_reinvite_origins(call: &Call) -> Vec<(String, String)> {
    let legs = std::iter::once(&call.a_leg).chain(&call.b_legs);
    legs.flat_map(|leg| leg.dialogs.iter().map(move |dialog| (leg, dialog)))
        .filter_map(|(leg, dialog)| {
            let sent = dialog.sent_invite.as_ref()?.sent.as_ref()?;
            let origin =
                next_owned_origin_on(leg, dialog).or_else(|| next_origin_on(leg, dialog))?;
            Some((sent.branch.clone(), origin))
        })
        .collect()
}

fn next_version(state: &DialogSdpSession) -> Option<String> {
    let line =
        sip_message::parse_origin_value(state.sent_origin.as_deref()?)?.next_version_line()?;
    Some(line.strip_prefix("o=")?.to_string())
}

/// `sdp`, a description the stack composed, stated under `origin` — the `o=`
/// value of the next version of the session the stack stated on the dialog
/// ([`next_origin_in_dialog`]) — where there is one; as composed otherwise.
pub fn in_dialog_session(sdp: Vec<u8>, origin: Option<&str>) -> Option<Vec<u8>> {
    match origin {
        Some(origin) => sip_message::under_origin(&sdp, origin).or(Some(sdp)),
        None => Some(sdp),
    }
}

/// `sdp`, a description the stack composed, as it leaves in its own `method`
/// request on `leg_id`'s dialog `dialog`, answering `answers`, the peer's
/// offer as the peer sent it, where it answers one: the next version of the
/// session the stack stated there where it stated one ([`next_origin_on`]),
/// and the dialog's session state records it ([`continue_on_leg`]), so what
/// another author describes there later continues it (RFC 3264 §8). On a
/// dialog beside the leg's confirmed one (a fork the answer retires) it leaves
/// as composed and no state records it: the leg's state is the confirmed
/// dialog's, and a response to the INVITE makes no second offer there (RFC
/// 3261 §13.2.1).
pub fn composed_on_dialog(
    call: &mut Call,
    leg_id: &str,
    dialog: &DialogId,
    sdp: Vec<u8>,
    method: &Method,
    answers: Option<&[u8]>,
    policy: &dyn SdpFormPolicy,
) -> Vec<u8> {
    let Some(leg) = leg_ref(call, leg_id) else { return sdp };
    if leg.dialogs.confirmed().is_some_and(|confirmed| confirmed.id() != *dialog) {
        return sdp;
    }
    let origin = leg
        .dialogs
        .by_tags(&dialog.our_tag, &dialog.peer_tag)
        .and_then(|held| next_origin_on(leg, held));
    let sdp = match origin {
        Some(origin) => sip_message::under_origin(&sdp, &origin).unwrap_or(sdp),
        None => sdp,
    };
    let leaving = Leaving::description(sdp);
    let rides = Rides::Request { method, answers, from: None };
    continue_on_leg(call, leg_id, Some(dialog), Author::Stack, rides, leaving, policy).body
}
