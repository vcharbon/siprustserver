//! The versions a leg's peer states of its sessions, noted as this stack
//! receives them ([`note_stated`]), wherever the description then goes: on to
//! the far party, to another leg or dialog, or no further than the stack, a
//! request refused before any rule reads it included. A response the dialog
//! gate drops unread states none. On each dialog the stack is the sender its
//! peer sees, so a version stated between the one that peer holds and the one
//! now leaving is one it never received, and shows there as no gap
//! ([`passes_unseen`], RFC 3264 §8); a version its author never stated is the
//! author's own skip.

use call::{Call, StatedVersions};
use sip_message::{parse_origin, parse_origin_value, DescriptionBound, SdpOrigin, SipMessage};

use super::sdp_role::Carried;
use super::sdp_session::leg_mut;

/// The most sessions a leg keeps the stated versions of: one per fork behind
/// it, or one per sess-id a peer opens. The session stated longest ago goes
/// first, and a version unseen in it then shows as a gap.
const MAX_SESSIONS: usize = 8;

/// Note the version `message`, received from `leg_id`'s peer, states in a
/// description that takes part in an offer/answer exchange: one in a method
/// that negotiates, a response below 300 where it is one (`Carried::of`).
pub fn note_stated(call: &mut Call, leg_id: &str, message: &SipMessage) {
    let (method, status, sdp) = match message {
        SipMessage::Request(req) => (req.method(), None, req.sdp()),
        SipMessage::Response(resp) => (resp.cseq().method(), Some(resp.status()), resp.sdp()),
    };
    if let (Some(sdp), true) = (sdp, Carried::of(method, status, true) != Carried::Outside) {
        note_version(call, leg_id, sdp);
    }
}

/// Note the version `sdp`, a description by `leg_id`'s peer, states. The
/// version last stated again, or one below the two kept, changes nothing, and
/// so does an origin line past the bound on a description's lines, which no
/// party is ever shown.
pub(super) fn note_version(call: &mut Call, leg_id: &str, sdp: &[u8]) {
    let origin = parse_origin(sdp)
        .filter(|origin| origin.value().len() <= DescriptionBound::DEFAULT.line_bytes);
    let (Some(now), Some(leg)) = (origin, leg_mut(call, leg_id)) else {
        return;
    };
    let sessions = &mut leg.sdp_facts.stated_versions;
    let (known, others): (Vec<_>, Vec<_>) =
        std::mem::take(sessions).into_iter().partition(|s| last_of(s, &now).is_some());
    let mut session = known
        .into_iter()
        .next()
        .unwrap_or_else(|| StatedVersions { last: now.value().to_string(), before: None });
    if let Some(last) = last_of(&session, &now) {
        let version = now.session_version;
        if version > last {
            session.before = Some(last);
            session.last = now.value().to_string();
        } else if version < last {
            session.before = session.before.max(Some(version));
        }
    }
    let past_the_cap = others.len().saturating_add(1).saturating_sub(MAX_SESSIONS);
    *sessions = others.into_iter().skip(past_the_cap).chain([session]).collect();
}

/// Whether `now`, a description's origin leaving toward a peer that holds
/// `held`, passes a version its author stated in between, one of `stated`:
/// that peer never received it.
pub(super) fn passes_unseen(stated: &[StatedVersions], held: &SdpOrigin, now: &SdpOrigin) -> bool {
    let unseen = held.session_version.saturating_add(1)..now.session_version;
    now.identifies_same_session(held)
        && stated.iter().any(|session| {
            last_of(session, now).is_some_and(|last| {
                session.before.into_iter().chain([last]).any(|v| unseen.contains(&v))
            })
        })
}

/// The highest version `session` keeps, where it is the session of `origin`.
fn last_of(session: &StatedVersions, origin: &SdpOrigin) -> Option<u64> {
    let last = parse_origin_value(&session.last)?;
    last.identifies_same_session(origin).then_some(last.session_version)
}

#[cfg(test)]
#[path = "stated_versions_tests.rs"]
mod tests;
