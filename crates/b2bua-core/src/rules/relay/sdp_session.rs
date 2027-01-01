//! The session description seam: every description this stack puts on a leg
//! passes here, with the leg its author spoke on, so each dialog carries ONE
//! session whoever authored what crosses it (RFC 3264 §8).
//!
//! A dialog carries the session of the author whose description opened it.
//! That author's own later descriptions continuing what the peer holds leave
//! as written while the stack has stated no version of its own in that
//! session, so a plain relay stays byte-transparent. Once the leg is confirmed
//! (its dialog answered), any other description is restated under the session
//! the dialog carries
//! ([`sip_message::restate`]): another leg's (a transfer target, a
//! rerouted destination, a media server), one of the stack's own, the
//! author's under a new sess-id, and the author's own once the stack has
//! restated. The same author's same version again within one exchange the
//! peer opened (a repeated provisional, the final repeating it) is the same
//! description: restated at the version already given. Each INVITE of the
//! peer, offerless included, and each UPDATE offer opens a new exchange, in
//! which even an unchanged description is the next version ([`note_request`]
//! names the requests that open none), but for the author's own restated in
//! place, below. What the peer then describes travels
//! back to that author in the author's stream order, each m-line at a slot the
//! author never described after the author's own
//! ([`sip_message::in_author_order`]). Before
//! confirmation (the initial INVITE, its provisionals and final) the first
//! description in a dialog opens its session; a later one there by another
//! author, or under another sess-id, is restated as that session's next
//! version (one early dialog, one session).
//!
//! Whatever its author wrote, what a peer receives keeps the m-lines it holds
//! (RFC 3264 §6, §8). An answer to the peer's offer carries exactly that
//! offer's m-lines ([`Answers`], worked out from the message the description
//! rides, [`Rides`]): each stream at the position the offer's
//! stream it answers held, as the offer's streams went on toward the answerer
//! ([`PeerDescribed`]), or by media type where the answer was made to another
//! offer (a replaced one); an offered m-line it does not answer leaves rejected
//! and a stream past the offer's is dropped. Any other description keeps every
//! m-line the stack last stated to the peer, an offer the peer refused aside
//! ([`super::held_description`]), one it no longer describes
//! rejected at its position, and every m-line its author wrote: a description
//! that is no answer is never trimmed (RFC 3264 §8). A description already so
//! laid leaves as written; one laid out keeps its `o=` line unless restated.
//! Only an answer goes back to the author of a laid description without the
//! m-lines that author never described: laid on the author's offer, or, where
//! the stack holds no reading of that offer, without the m-lines rejected in
//! those slots, its own padding of the offer ([`Answers::Unread`]).
//!
//! A later response to an INVITE whose offer a reliable provisional already
//! answered on the dialog, and the final to an offerless INVITE whose offer a
//! reliable provisional carried and the peer's PRACK answered (RFC 3262 §5),
//! carry no description the peer reads (RFC 3261 §13.2.1). Whatever its
//! author wrote, such a response carries the session the peer holds where that
//! is coherent, otherwise none (RFC 6337 §3.1.1): from the author of that
//! session, the session byte for byte where nothing left after it
//! ([`Answers::Given`]), no description where an offer did
//! ([`LaterResponse`]), its media type and the lines describing it going
//! with it; a provisional stating a version below the one
//! the peer holds leaves without its description. A response from another
//! author answers the INVITE's offer as a first one does; to an offerless
//! INVITE it carries no description.
//!
//! What a peer receives continues what it last received: where the author
//! stated a version this peer never received ([`super::stated_versions`]) —
//! the stack took the description itself, or another dialog or leg did — the
//! author's own next description, stating a version past that one, is
//! restated — a repeat of what the peer holds at that version, a change at the
//! next. So is the author's own description that breaks what the peer holds
//! (RFC 3264 §8), early dialog or confirmed: another username, nettype,
//! addrtype or address under the same sess-id, a version below the held one,
//! or the held version over another description; the stack never refuses it. A
//! version the author never stated is its own skip and leaves as written. Such
//! a restatement, and the author's later ones while the stack restates nothing
//! else there, change only its `o=` line: each stream keeps its own slot
//! ([`sip_message::Placement::OwnSlots`]), and none is a restatement of the
//! call's for the form policy. Each of those later ones is
//! likewise a repeat at the held version when, so restated, it describes what
//! the peer holds (a stated slot the author no longer describes kept rejected
//! as before), a change at the next, whatever exchange it rides and whatever
//! version its author states: an author stepping its own version over an
//! unchanged description keeps the held one, as RFC 3264 §8 allows an
//! identical description.
//!
//! Inside an early dialog, a description of the stack's own that already
//! states the next version of the session the dialog carries (an answer it
//! composed as that session's author would) leaves as written and counts as a
//! version the stack stated; the author's later descriptions in that dialog
//! are then restated above it as on a confirmed one. Each early dialog of a
//! leg keeps its own session state, the confirming one handing its to the leg
//! and the others keeping theirs (RFC 3261 §12.1.2): a leg the stack dialled
//! tells them apart by the peer's tag, the caller's leg by this stack's.
//!
//! Streams grouped under BUNDLE (RFC 8843) are out of scope, as for an answer
//! the stack composes ([`sip_message::answer_from_own`]): the seam records
//! each m-line's `m=` value alone, no `mid`, so a laid description keeps its
//! author's `group` line as written and a rejected m-line it adds carries no
//! `mid`.
//!
//! A description that moves the version the peer holds leaves, inside a
//! dialog, in the form the service's [`SdpFormPolicy`] gives it from what the
//! seam knows ([`SdpCrossing`]): as written, or re-serialized
//! ([`sip_message::canonical_form`]); in the initial INVITE's exchange, as
//! written. One that keeps the version the peer holds leaves in the form that
//! version first left in, so the peer receives the same bytes at that version
//! (RFC 3264 §8); the policy is not asked about it. Whether the stack has
//! restated anything in the call is the call's fact: each leg records the
//! restatements it carried, in whichever of its dialogs
//! ([`call::LegSdpFacts`]), so a fork that loses leaves its restatements to
//! the call.
//!
//! Where the call states an origin this stack owns
//! ([`crate::config::LegOrigin::Owned`]), all of the above decides what a
//! description says, and the description then leaves under the origin the
//! stack owns on its dialog ([`super::owned_origin`]); the session state above
//! still records the author's origins, so what a peer describes travels back
//! as without the policy. Under that origin every session description the
//! stack sends on a dialog states the dialog's own origin: one whose `o=`
//! line no reader accepts takes it as text, and one outside any exchange
//! ([`Carried::Outside`]) the dialog's current origin, advancing nothing.

use std::borrow::Cow;
use std::sync::Arc;

use call::{
    Call, DialogId, DialogSdpSession, Leg, LegSdpFacts, LegState, PeerDescribed, SentDescription,
};

use super::body::{description_in, spliced};
use super::held_description::{note_sent, LaterResponse};
use super::owned_origin::{self, Owner};
use super::sdp_dialogs::{dialog_session, dialog_session_mut, start_early_session};
use super::sdp_role::{authored_on, later, note_answered, role, Answers, Carried, Rides, Role};
use super::stated_versions::passes_unseen;

use crate::config::{SdpCrossing, SdpForm, SdpFormPolicy};
use crate::effects::{OutboundBody, OutboundSipEffect};
use sip_message::{
    answer_layout, canonical_form, held_layout, in_author_order, parse_origin, parse_origin_value,
    restate, DescriptionAt, Layout, Method, OriginLine, Placement, SipRequest, StatedSession,
    Undescribed,
};

pub use super::leaving::{Author, Leaving};

/// `leaving`, written by `author`, as it leaves on `leg_id` inside its dialog
/// `dialog` (`None`: the leg's one dialog, or none yet) in the message
/// `rides` names, with that dialog's session state updated to what its
/// session description says. Where the description stands in the
/// offer/answer exchange, and which offer of the peer's it answers, follow
/// from `rides`. A response to an INVITE whose offer a reliable provisional
/// shown on `dialog` already answered (RFC 3262 §5), by the author of the
/// session the peer holds there, leaves without its description, the media
/// type and the lines describing it following what is left, where an offer
/// left on the dialog after that session; below 300 it otherwise carries that
/// session byte for byte (RFC 3261 §13.2.1, RFC 6337 §3.1.1). So does the
/// final to an offerless INVITE whose offer a reliable provisional shown there
/// carried and the peer's PRACK answered; by another author it leaves without
/// its description, PRACKed or not. Every other message keeps its media type
/// and lines as they are. A 2xx relayed back for a request that carried an
/// offer records that the responding peer holds the offer this stack sent it
/// on the dialog it answered; so does a request describing a peer's answer
/// (its PRACK's) for the dialog it came on, an ACK describing the answer to
/// its 2xx's offer for its sender's, and this stack's 2xx to a PRACK naming a
/// reliable provisional that carried this stack's offer, for `dialog`. An
/// answer going back to its author's leg is put in that author's stream order
/// as the stack laid the offer on the author's dialog it came on. Each dialog
/// of `leg_id` but the confirmed one carries its own state (RFC 3261 §12.1.2):
/// on a leg this stack dialled, told apart by the peer's tag, what the opening
/// INVITE stated until something crosses it, the leg confirmed or not; on the
/// caller's leg, told apart by this stack's tag, none until a description
/// crosses it. The leg keeps the opening state until
/// [`adopt_confirmed_dialog`](super::adopt_confirmed_dialog) /
/// [`adopt_answered_caller_dialog`](super::adopt_answered_caller_dialog) hand it
/// the confirming dialog's. The leg's facts ([`LegSdpFacts`]) are the leg's,
/// whichever dialog the description crosses. A body that carries no session
/// description leaves as it is. A framed description is restated through
/// [`DescriptionAt::restated`]; a body it refuses leaves as it is, the
/// dialog's session state and the leg's restatement fact as they stood.
/// A version at the top of its range has no next one: a description that would
/// be restated above it leaves as written, and opens the session anew where the
/// stack had stated no version of its own (RFC 3264 §8 — never a wrapped one).
/// `policy` decides the form of an in-dialog description that moves the
/// version the peer holds; one that keeps it leaves in the form it first left
/// in. With the `media` feature, an anchored call's description is first
/// moved onto the relay (`anchor::anchor_on_leg`), so the state records what
/// left.
pub fn continue_on_leg(
    call: &mut Call,
    leg_id: &str,
    dialog: Option<&DialogId>,
    author: Author<'_>,
    rides: Rides<'_>,
    leaving: Leaving,
    policy: &dyn SdpFormPolicy,
) -> Leaving {
    let crossing = role(rides, None);
    let stands = (crossing.carried, crossing.answers.part());
    let wrote = author.leg().and_then(|_| StatedSession::of(leaving.stated()?));
    let leaving = crate::anchor::anchor_on_leg(call, leg_id, dialog, author, stands, leaving);
    let later = later(call, leg_id, dialog, author, rides);
    let leaving = match later {
        Some(LaterResponse::Withholds) => leaving.without_description(),
        _ => leaving,
    };
    let Role { carried, answers } = role(rides, later);
    let description =
        description_in(&leaving.body, leaving.content_type.as_ref(), &leaving.headers);
    let described = description.is_some();
    let authored_on = authored_on(rides);
    let wrote = wrote.as_ref();
    let crossing = Crossing { dialog, author, authored_on, wrote, carried, answers };
    let body = continue_crossing(call, leg_id, crossing, leaving.body, description, policy);
    note_answered(call, leg_id, dialog, author, rides, described);
    Leaving { body, ..leaving }
}

/// [`continue_on_leg`] for a response, riding `rides`, that `author`'s peer
/// gives in a dialog another's answer retired, relayed back into `dialog`: the
/// session `dialog` carries continues, whichever dialog of `leg_id` it is. What
/// a retired dialog says never moves the call's media relay
/// (`anchor::anchor_from_retired`), completes no
/// exchange of its author's leg, and is not what that leg's peer last described
/// ([`LegSdpFacts::peer_described`]).
pub fn continue_from_retired(
    call: &mut Call,
    leg_id: &str,
    dialog: &DialogId,
    author: Author<'_>,
    rides: Rides<'_>,
    leaving: Leaving,
    policy: &dyn SdpFormPolicy,
) -> Leaving {
    let Role { carried, answers } = role(rides, None);
    let moved = crate::anchor::is_secured(call);
    let wrote = author.leg().filter(|_| moved);
    let wrote = wrote.and_then(|_| StatedSession::of(leaving.stated()?));
    let stands = (carried, answers.part());
    let leaving = crate::anchor::anchor_from_retired(call, leg_id, dialog, author, stands, leaving);
    let description =
        description_in(&leaving.body, leaving.content_type.as_ref(), &leaving.headers);
    let authored_on = authored_on(rides);
    let wrote = wrote.as_ref();
    let crossing = Crossing { dialog: Some(dialog), author, authored_on, wrote, carried, answers };
    let from = author.leg();
    let described = from.and_then(|from| leg_ref(call, from)?.sdp_facts.peer_described.clone());
    let body = continue_crossing(call, leg_id, crossing, leaving.body, description, policy);
    if let Some(from) = from.and_then(|from| leg_mut(call, from)) {
        from.sdp_facts.peer_described = described;
    }
    Leaving { body, ..leaving }
}

/// `body`, holding its session description at `description` (`None`: it
/// holds none), as it leaves on `leg_id` the way `crossing` says, with the
/// crossed dialog's session state updated to what it says
/// ([`continue_on_leg`], once the description's role is known).
pub(super) fn continue_crossing(
    call: &mut Call,
    leg_id: &str,
    crossing: Crossing<'_>,
    body: Vec<u8>,
    description: Option<DescriptionAt>,
    policy: &dyn SdpFormPolicy,
) -> Vec<u8> {
    let owner = leg_ref(call, leg_id).and_then(|leg| Owner::of(call, leg, crossing.dialog));
    let formed = Formed { policy, call_restated: has_restated(call), owner: owner.as_ref() };
    if let Some(id) = crossing.dialog {
        start_early_session(call, leg_id, id);
    }
    continue_session(call, leg_id, crossing, body, description, formed)
}

/// What a description is as it crosses: the dialog it crosses, who wrote it
/// and on which dialog of the author's leg it came (`None`: that leg's one
/// dialog), what the peer that wrote it stated before it was moved onto a
/// relay (`None`: it crosses as that peer wrote it), where it stands in its
/// exchange, and the peer's offer it answers.
#[derive(Clone, Copy)]
pub(super) struct Crossing<'a> {
    pub(super) dialog: Option<&'a DialogId>,
    pub(super) author: Author<'a>,
    pub(super) authored_on: Option<&'a DialogId>,
    pub(super) wrote: Option<&'a StatedSession>,
    pub(super) carried: Carried,
    pub(super) answers: Answers<'a>,
}

/// [`continue_on_leg`] on the session state the crossed dialog carries
/// ([`dialog_session_mut`]) and the leg's facts. Before any
/// version is decided, the description is laid on the m-lines the peer holds
/// (RFC 3264 §6, §8): an answer on the peer's offer, any other description
/// over every m-line the stack last stated to the peer, a stream it no longer
/// describes kept rejected ([`sip_message::sdp_layout`]). A description so laid
/// is what the peer receives, its `o=` line as written unless restated.
fn continue_session(
    call: &mut Call,
    leg_id: &str,
    crossing: Crossing<'_>,
    body: Vec<u8>,
    description: Option<DescriptionAt>,
    formed: Formed<'_>,
) -> Vec<u8> {
    let Crossing { dialog, author, authored_on, wrote, carried, answers } = crossing;
    let Some(at) = description else {
        return body;
    };
    if carried == Carried::Outside {
        return match (formed.owner, dialog_session(call, leg_id, dialog)) {
            (Some(owner), Some(state)) => {
                spliced(body, &at, |sdp| owned_origin::current(state, owner, sdp))
            }
            _ => body,
        };
    }
    let read = body.get(at.range()).and_then(|sdp| Some((sdp, parse_origin(sdp)?.session_id)));
    let Some((sdp, session_id)) = read else {
        left_unread(call, leg_id, dialog);
        return match (formed.owner, dialog_session_mut(call, leg_id, dialog)) {
            (Some(owner), Some(state)) => {
                spliced(body, &at, |sdp| owned_origin::own(state, owner, sdp))
            }
            _ => body,
        };
    };
    if matches!(answers, Answers::Given) {
        let held = dialog_session(call, leg_id, dialog)
            .and_then(|s| s.held_description.as_ref())
            .map(|held| held.bytes.clone());
        return held.and_then(|held| at.restated(&body, &held).ok()).unwrap_or(body);
    }
    let undescribed = match answers {
        Answers::Unread => Undescribed::Dropped,
        _ => Undescribed::Follows,
    };
    let reordered = match author {
        Author::Leg(from) if carried.in_dialog() => {
            in_restated_author_order(call, from, authored_on, leg_id, sdp, undescribed)
        }
        _ => None,
    };
    if let Author::Leg(from) = author {
        let order = reordered.as_ref().map(|(_, order)| order.clone());
        note_crossing(call, from, wrote.cloned().or_else(|| StatedSession::of(sdp)), order);
    }
    let reordered = reordered.map(|(sdp, _)| sdp);
    let written = reordered.as_deref().unwrap_or(sdp);
    let passes_unseen = passes_a_version_unseen(call, (leg_id, dialog), author, written);
    let Some(leg) = leg_ref(call, leg_id) else {
        return body;
    };
    let leg_state = leg.state();
    let exchanges_opened = leg.sdp_facts.exchanges_opened;
    let answer = answer_layout_on(&leg.sdp_facts, answers, written);
    let Some(state) = dialog_session_mut(call, leg_id, dialog) else {
        return body;
    };
    let laid_out =
        |layout: &Layout| restate(written, OriginLine::AsWritten, Placement::Given(layout));
    let laid = match &answer {
        Some(layout) => (!layout.keeps(stream_count(written))).then(|| laid_out(layout)).flatten(),
        None => held_layout(written, &state.sent_media).and_then(|layout| laid_out(&layout)),
    };
    let sdp = laid.as_ref().map_or(written, |l| l.sdp.as_slice());
    let repeat_key = carried
        .in_dialog()
        .then(|| parse_origin(sdp))
        .flatten()
        .map(|o| format!("{exchanges_opened} {}", o.value()));
    let already_stated = author == Author::Stack
        && carried.in_dialog()
        && matches!(leg_state, LegState::Trying | LegState::Early)
        && stated(state).is_some_and(|s| states_next_version(sdp, &s.origin));
    let authors = is_session_author(state, author, &session_id);
    let own = authors && !state.restated;
    let skips = own && passes_unseen;
    let breaks = own && breaks_what_was_held(state, sdp);
    let in_place = skips || breaks || (authors && state.restated && state.restated_in_place);
    let in_session = match carried {
        Carried::Opening => state.sent_origin.is_some(),
        _ if carried.in_dialog() => match leg_state {
            LegState::Confirmed => true,
            LegState::Trying | LegState::Early => state.restated || skips || breaks,
            LegState::Terminated => false,
        },
        _ => false,
    };
    let restated = (in_session && !already_stated && (!own || skips || breaks))
        .then(|| stated(state))
        .flatten()
        .and_then(|stated| {
            let placement = match &answer {
                Some(layout) => Placement::Given(layout),
                None if in_place => Placement::OwnSlots,
                None => Placement::ByKind,
            };
            let repeat = if in_place {
                repeats_what_was_held(state, written, &stated, placement)
            } else {
                carried == Carried::Answering && repeats(state, author, repeat_key.as_deref())
            };
            let origin = if repeat { OriginLine::Held(&stated) } else { OriginLine::Next(&stated) };
            restate(written, origin, placement)
        });
    let restating = restated.is_some();
    let restates_call = restating && !in_place;
    let displaced = (carried.in_dialog() && matches!(answers, Answers::Nothing))
        .then(|| Box::new(state.layout()));
    let held = at.is_framed().then(|| state.clone());
    let out = match restated {
        Some(r) => {
            state.sent_slots = r.slots.into();
            state.sent_slots_author = match author {
                Author::Leg(from) => Some(from.to_string()),
                Author::Stack => None,
            };
            state.restated_from = repeat_key.map(Into::into);
            state.restated_in_place = in_place;
            state.restated = true;
            Cow::Owned(r.sdp)
        }
        None => {
            (state.sent_slots, state.sent_slots_author) = match (&laid, author) {
                (Some(laid), Author::Leg(from)) => {
                    (laid.slots.as_slice().into(), Some(from.to_string()))
                }
                _ => (Arc::default(), None),
            };
            state.restated_from = None;
            if already_stated {
                state.restated = true;
                state.restated_in_place = false;
            } else if carried == Carried::Opening || state.sent_origin.is_none() || !state.restated
            {
                state.session_author = match author {
                    Author::Leg(from) => Some(from.to_string()),
                    Author::Stack => None,
                };
                state.session_id = Some(session_id.as_str().into());
                state.restated = false;
                state.restated_in_place = false;
            }
            Cow::Borrowed(sdp)
        }
    };
    if is_session_author(state, author, &session_id) {
        state.author_origin = parse_origin(sdp).map(|o| o.value().into());
    }
    let reformed = if keeps_held_version(state, &out) {
        state.sent_canonical
    } else {
        carried.in_dialog() && formed.canonical(author, restating, restates_call)
    };
    let composed = StatedSession::of(&out)
        .map(|now| (now, parse_origin(&out).map(|o| digest(&o.body_excluding_origin))));
    let out = match reformed.then(|| canonical_form(&out)).flatten() {
        Some(canonical) => Cow::Owned(canonical),
        None => out,
    };
    let out = match formed.owner.and_then(|owner| owned_origin::own(state, owner, &out)) {
        Some(owned) => Cow::Owned(owned),
        None => out,
    };
    if let Some((now, composed_digest)) = composed {
        state.sent_origin = Some(now.origin.into());
        state.sent_media = now.media.into();
        state.sent_digest = composed_digest;
        state.sent_canonical = reformed;
        note_sent(state, &out, author, !matches!(answers, Answers::Nothing), displaced);
    }
    if matches!(out, Cow::Borrowed(_)) && reordered.is_none() && laid.is_none() {
        return body;
    }
    match at.restated(&body, &out) {
        Ok(joined) => {
            if let (true, Some(leg)) = (restates_call, leg_mut(call, leg_id)) {
                leg.sdp_facts.has_restated = true;
            }
            joined
        }
        Err(_) => {
            if let Some(held) = held {
                *state = held;
                state.take_displaced();
            }
            if let (Author::Leg(from), Some(as_written)) = (author, body.get(at.range())) {
                let stated = wrote.cloned().or_else(|| StatedSession::of(as_written));
                note_crossing(call, from, stated, None);
            }
            body
        }
    }
}

/// Record that a description the stack cannot read left on `leg_id`'s dialog
/// `dialog` as written: no stream order of an earlier restatement applies to
/// what the peer sends back ([`in_restated_author_order`]).
fn left_unread(call: &mut Call, leg_id: &str, dialog: Option<&DialogId>) {
    if let Some(state) = dialog_session_mut(call, leg_id, dialog) {
        state.take_displaced();
        state.sent_slots = Arc::default();
        state.sent_slots_author = None;
    }
}

/// Record `wrote`, what the peer of `from` stated (`None`: unread), as that
/// peer's last description to leave on another leg, its streams in the
/// positions `order` gives them there (as written where `None`).
fn note_crossing(
    call: &mut Call,
    from: &str,
    wrote: Option<StatedSession>,
    order: Option<Vec<Option<u32>>>,
) {
    let Some(leg) = leg_mut(call, from) else {
        return;
    };
    leg.sdp_facts.peer_described = wrote.map(|described| {
        let order = order
            .unwrap_or_else(|| (0..described.media.len()).map(|j| u32::try_from(j).ok()).collect());
        Box::new(PeerDescribed { origin: described.origin, media: described.media, order })
    });
}

/// The layout of `sdp`, a description going to the peer whose leg's facts
/// are `facts`, on the peer's offer `answers` names (RFC 3264 §6): by the
/// positions its streams took on the way where that offer is known as it
/// crossed (a relayed request's, or the peer's last description to leave on
/// another leg), by media type otherwise. `None` where it answers no offer of
/// the peer's, or none the stack can read.
fn answer_layout_on(facts: &LegSdpFacts, answers: Answers<'_>, sdp: &[u8]) -> Option<Layout> {
    match answers {
        Answers::Nothing | Answers::Given | Answers::Unread => None,
        Answers::Crossed(p) => Some(answer_layout(sdp, &p.media, Some(&p.order))),
        Answers::Offer(offer) => {
            let offer = StatedSession::of(offer)?;
            let relayed = facts.peer_described.as_deref().filter(|p| records(p, &offer));
            Some(match relayed {
                Some(p) => answer_layout(sdp, &p.media, Some(&p.order)),
                None => answer_layout(sdp, &offer.media, None),
            })
        }
    }
}

/// The crossing of `offer`, the offer `from`'s peer made in a request that
/// just left on another leg: the leg's last crossing where it records that
/// offer, `None` where the offer did not cross as one the stack could read.
pub fn offer_crossed(call: &Call, from: &str, offer: &[u8]) -> Option<Box<PeerDescribed>> {
    let offer = StatedSession::of(offer)?;
    leg_ref(call, from)?.sdp_facts.peer_described.clone().filter(|p| records(p, &offer))
}

/// `crossed` records `offer`: the same `o=` and `m=` values.
fn records(crossed: &PeerDescribed, offer: &StatedSession) -> bool {
    crossed.origin == offer.origin && crossed.media == offer.media
}

/// How many m-lines `sdp` carries.
fn stream_count(sdp: &[u8]) -> usize {
    sip_message::parse_sdp_body(sdp).map_or(0, |d| d.media.len())
}

/// Count the offer/answer exchange `req`, received from `leg_id`'s peer,
/// opens: an INVITE, offerless included (RFC 3264 §5), unless it meets
/// [`call::helpers::invite_glare`]; an UPDATE carrying a description unless
/// it meets an UPDATE of that peer awaiting its final or an open offer
/// ([`b2bua_sdk::open_offer::open_offer`], RFC 3311 §5.2). Nothing else.
/// `source` is the dialog the request names, as the dialog gate resolved it.
/// With the `media` feature, an anchored call's held offer goes with the
/// exchange it belonged to (`anchor::exchange_opened`).
pub fn note_request(call: &mut Call, leg_id: &str, req: &SipRequest, source: Option<&DialogId>) {
    let opens = match req.method() {
        Method::Invite => !call::helpers::invite_glare(call, leg_id, source),
        Method::Update => {
            req.sdp().is_some()
                && !call::helpers::peer_update_pending(call, leg_id, source)
                && b2bua_sdk::open_offer::open_offer(call, leg_id, source).is_none()
        }
        _ => false,
    };
    if let (true, Some(leg)) = (opens, leg_mut(call, leg_id)) {
        leg.sdp_facts.exchanges_opened = leg.sdp_facts.exchanges_opened.saturating_add(1);
        crate::anchor::exchange_opened(call);
    }
}

/// The session state of the dialog of a leg this stack opens with `invite`,
/// its initial INVITE, whose description `author` wrote.
pub fn opened(invite: &OutboundSipEffect, author: Author<'_>) -> DialogSdpSession {
    let OutboundBody::Request(req) = &invite.body else {
        return DialogSdpSession::default();
    };
    let Some(sdp) = req.sdp() else {
        return DialogSdpSession::default();
    };
    let (Some(stated), Some(origin)) = (StatedSession::of(sdp), parse_origin(sdp)) else {
        return DialogSdpSession::default();
    };
    DialogSdpSession {
        sent_origin: Some(stated.origin.into()),
        sent_media: stated.media.into(),
        sent_digest: Some(digest(&origin.body_excluding_origin)),
        sent_description: Some(Arc::new(SentDescription {
            bytes: sdp.to_vec(),
            author: author.leg().map(str::to_string),
            displaced: None,
        })),
        author_origin: matches!(author, Author::Leg(_)).then(|| origin.value().into()),
        session_author: match author {
            Author::Leg(from) => Some(from.to_string()),
            Author::Stack => None,
        },
        session_id: Some(origin.session_id.into()),
        ..DialogSdpSession::default()
    }
}

/// Whether `sdp` states the version after `stated` of the session `stated`
/// names: the same five identity fields, the version one up.
fn states_next_version(sdp: &[u8], stated: &str) -> bool {
    match (parse_origin(sdp), parse_origin_value(stated)) {
        (Some(now), Some(before)) => {
            now.identifies_same_session(&before)
                && before.session_version.checked_add(1) == Some(now.session_version)
        }
        _ => false,
    }
}

/// Whether `author`, stating `session_id`, is the author of the session
/// `state`'s dialog carries, under that session's sess-id. Unrestated, its
/// description continues that session by its own account.
fn is_session_author(state: &DialogSdpSession, author: Author<'_>, session_id: &str) -> bool {
    match author {
        Author::Leg(from) => {
            state.session_author.as_deref() == Some(from)
                && state.session_id.as_deref() == Some(session_id)
        }
        Author::Stack => false,
    }
}

/// Whether `sdp`, by `author`, passes a version its author stated above the one
/// `leg_id`'s peer holds on its dialog `dialog`: that peer never received it,
/// so the author's own continuation of the session it holds is restated to
/// continue that one (RFC 3264 §8).
fn passes_a_version_unseen(
    call: &Call,
    (leg_id, dialog): (&str, Option<&DialogId>),
    author: Author<'_>,
    sdp: &[u8],
) -> bool {
    let held = dialog_session(call, leg_id, dialog)
        .and_then(|state| parse_origin_value(state.sent_origin.as_deref()?));
    let author = author.leg().and_then(|from| leg_ref(call, from));
    match (author, held, parse_origin(sdp)) {
        (Some(author), Some(held), Some(now)) => {
            passes_unseen(&author.sdp_facts.stated_versions, &held, &now)
        }
        _ => false,
    }
}

/// Whether `sdp`, its author's own continuation of the session `state`
/// carries, breaks what the peer holds under it (RFC 3264 §8): another
/// username, nettype, addrtype or address under the same sess-id, a version
/// below the held one, or the held version over another description. The peer
/// receives it restated: a repeat of what it holds at that version, a change
/// at the next.
fn breaks_what_was_held(state: &DialogSdpSession, sdp: &[u8]) -> bool {
    let (Some(now), Some(held)) =
        (parse_origin(sdp), state.sent_origin.as_deref().and_then(parse_origin_value))
    else {
        return false;
    };
    let changed = state.sent_digest.is_some_and(|d| d != digest(&now.body_excluding_origin));
    !now.identifies_same_session(&held)
        || now.session_version < held.session_version
        || (now.session_version == held.session_version && changed)
}

/// Whether `sdp` states the version of the session the peer last received
/// under `state`: the same five identity fields, the same version.
fn keeps_held_version(state: &DialogSdpSession, sdp: &[u8]) -> bool {
    match (parse_origin(sdp), state.sent_origin.as_deref().and_then(parse_origin_value)) {
        (Some(now), Some(held)) => {
            now.identifies_same_session(&held) && now.session_version == held.session_version
        }
        _ => false,
    }
}

/// Whether `sdp`, its author's own description restated in place over
/// `stated`, would leave at the held version as what the peer last received
/// under `state`, apart from the `o=` line: a repeat, kept at that version.
/// The comparison is on the restatement under `placement`, so a stated slot
/// the author no longer describes, kept rejected, is part of the repeat; an
/// answer is compared as laid on the offer it answers.
fn repeats_what_was_held(
    state: &DialogSdpSession,
    sdp: &[u8],
    stated: &StatedSession,
    placement: Placement<'_>,
) -> bool {
    let again = restate(sdp, OriginLine::Held(stated), placement);
    let now =
        again.and_then(|held| parse_origin(&held.sdp).map(|o| digest(&o.body_excluding_origin)));
    now.is_some() && now == state.sent_digest
}

/// The 64-bit FNV-1a digest of `text`: stable across processes and builds,
/// so a replicated call compares alike on every node.
pub(super) fn digest(text: &str) -> u64 {
    text.bytes()
        .fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
}

/// `sdp`, written by the peer of `from` on its dialog `on` (`None`: the leg's
/// one dialog) and going to `to`, in the stream order of `to`'s description
/// the stack last restated toward `from` on that dialog ([`dialog_session`]),
/// or `None` where that description was not `to`'s (or not restated or laid
/// out at all), an m-line rejected in a slot `to` never described as
/// `undescribed` says, or `None` where it already is; with it, where each of
/// `sdp`'s m-lines went ([`in_author_order`]).
fn in_restated_author_order(
    call: &Call,
    from: &str,
    on: Option<&DialogId>,
    to: &str,
    sdp: &[u8],
    undescribed: Undescribed,
) -> Option<(Vec<u8>, Vec<Option<u32>>)> {
    let state = dialog_session(call, from, on)?;
    if state.sent_slots_author.as_deref() != Some(to) || state.sent_slots.is_empty() {
        return None;
    }
    let ordered = in_author_order(sdp, &state.sent_slots, undescribed)?;
    Some((ordered.sdp?, ordered.order))
}

/// Whether a description by `author` under `key` (the count of the exchanges
/// the peer opened so far and its `o=` value) repeats the one the stack last
/// restated on the leg — whether that one left in a response or in a request
/// (the author's nested offer repeated by its final).
fn repeats(state: &DialogSdpSession, author: Author<'_>, key: Option<&str>) -> bool {
    let Author::Leg(from) = author else { return false };
    state.sent_slots_author.as_deref() == Some(from)
        && key.is_some()
        && state.restated_from.as_deref() == key
}

/// What the stack last stated in the dialog whose session state is `state`,
/// as the next restatement continues it.
fn stated(state: &DialogSdpSession) -> Option<StatedSession> {
    let origin = state.sent_origin.as_deref()?.to_string();
    Some(StatedSession { origin, media: state.sent_media.to_vec() })
}

/// The policy deciding an in-dialog description's form, whether the call had
/// a restatement before this description, and the origin this stack owns on
/// the dialog, if it owns one.
#[derive(Clone, Copy)]
struct Formed<'a> {
    policy: &'a dyn SdpFormPolicy,
    call_restated: bool,
    owner: Option<&'a Owner>,
}

impl Formed<'_> {
    /// Whether the policy re-serializes an in-dialog description by `author`
    /// that moves the version the peer holds, `restating` it or not; its
    /// restatement `restates_call` unless it is its author's own in place,
    /// which leaves every other description in its author's form.
    fn canonical(&self, author: Author<'_>, restating: bool, restates_call: bool) -> bool {
        self.policy.form(&SdpCrossing {
            by_peer: matches!(author, Author::Leg(_)),
            restated: restating,
            call_restated: self.call_restated || restates_call,
        }) == SdpForm::Canonical
    }
}

/// Whether this stack has restated a description anywhere in `call`, in any
/// dialog of any leg ([`call::LegSdpFacts::has_restated`]).
fn has_restated(call: &Call) -> bool {
    std::iter::once(&call.a_leg).chain(&call.b_legs).any(|leg| leg.sdp_facts.has_restated)
}

pub(super) fn leg_ref<'a>(call: &'a Call, leg_id: &str) -> Option<&'a Leg> {
    std::iter::once(&call.a_leg).chain(&call.b_legs).find(|l| l.leg_id == leg_id)
}

pub(super) fn leg_mut<'a>(call: &'a mut Call, leg_id: &str) -> Option<&'a mut Leg> {
    std::iter::once(&mut call.a_leg).chain(call.b_legs.iter_mut()).find(|l| l.leg_id == leg_id)
}

#[cfg(test)]
#[path = "sdp_session_tests.rs"]
mod tests;
