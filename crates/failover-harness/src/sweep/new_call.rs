//! A new call fails fast: the judge of a cell whose caller had heard no
//! response when the incident struck. Such a call was never accepted, so the
//! uncut comparison does not hold it; it is served, refused with a bare 5xx,
//! or, while only the struck node received its INVITE, left to the caller's
//! own timeout so the caller reroutes it. Never a provisional and then no
//! final, never another refusal, never silence from a living worker.

use std::net::SocketAddr;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Kind, RecordedSipEntry};

use super::uncut::Observed;

/// Whether any response was delivered to `caller` in `entries`: the call it
/// placed has been accepted.
pub(super) fn accepted(entries: Vec<RecordedSipEntry>, caller: SocketAddr) -> bool {
    CaptureIndex::new(entries)
        .iter()
        .any(|(_, e, m)| e.delivered && e.to == caller && matches!(m.kind, Kind::Response(_)))
}

/// Whether an INVITE was delivered in `entries` to one of `workers` other
/// than `struck`: a living worker received the call.
pub(super) fn reached_another_worker(
    entries: Vec<RecordedSipEntry>,
    workers: &[SocketAddr],
    struck: SocketAddr,
) -> bool {
    CaptureIndex::new(entries).iter().any(|(_, e, m)| {
        e.delivered
            && e.to != struck
            && workers.contains(&e.to)
            && m.method() == Some(&Method::Invite)
    })
}

/// Whether the first final `observed` delivered to `caller`'s initial INVITE
/// is a 2xx: the call was served, and the uncut comparison holds it.
pub(super) fn served(observed: &Observed, caller: &str) -> bool {
    let answers = observed.initial_invite_answers(caller);
    answers.into_iter().find(|s| *s >= 200).is_some_and(|s| (200..300).contains(&s))
}

/// How the answers `observed` delivered to `caller`'s initial INVITE break
/// the rule; `None` when the call was served (a 2xx), refused with a 5xx
/// after no provisional but a 100, or drew nothing at all while `silence`
/// is allowed: no living worker received it.
pub(super) fn difference(observed: &Observed, caller: &str, silence: bool) -> Option<String> {
    let answers = observed.initial_invite_answers(caller);
    let finals: Vec<u16> = answers.iter().copied().filter(|s| *s >= 200).collect();
    let provisional = answers.iter().any(|s| (101..200).contains(s));
    let tried = answers.contains(&100);
    match finals.first() {
        Some(200..=299) => None,
        Some(500..=599) if !provisional => None,
        None if silence && !provisional && !tried => None,
        _ => Some(format!(
            "a new call never accepted: its INVITE drew {answers:?}{}, neither served, a bare \
             5xx, nor nothing while only the struck node received it",
            if silence { "" } else { " from a living worker" }
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(statuses: &[u16]) -> Observed {
        Observed::with_invite_answers("alice", statuses)
    }

    #[test]
    fn served_refused_bare_or_silent_holds() {
        assert_eq!(difference(&caller(&[100, 180, 200]), "alice", false), None);
        assert_eq!(difference(&caller(&[503]), "alice", false), None);
        assert_eq!(difference(&caller(&[100, 503]), "alice", false), None);
        assert_eq!(difference(&caller(&[]), "alice", true), None);
    }

    #[test]
    fn only_a_first_final_2xx_is_served() {
        assert!(served(&caller(&[100, 180, 200]), "alice"));
        assert!(!served(&caller(&[100, 503]), "alice"));
        assert!(!served(&caller(&[100]), "alice"));
    }

    #[test]
    fn a_provisional_then_nothing_or_another_refusal_breaks_it() {
        assert!(difference(&caller(&[100]), "alice", true).is_some(), "a 100 then nothing");
        assert!(difference(&caller(&[180]), "alice", true).is_some(), "a 180 then nothing");
        assert!(difference(&caller(&[180, 503]), "alice", true).is_some(), "a ringing 5xx");
        assert!(difference(&caller(&[480]), "alice", true).is_some(), "a 4xx");
        assert!(difference(&caller(&[]), "alice", false).is_some(), "a living worker's silence");
    }
}
