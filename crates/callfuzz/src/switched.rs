//! What a system owes the parties of a call it moved from its first
//! destination to its second, judged on their wire alone ([`breaches`]): a
//! transaction of its own per attempt, none once the system took the caller's
//! CANCEL, the first destination released, and the caller moved to the media
//! of the second. The final she gets, and each dialog she sees, are the
//! scenario's and the RFC audit's. The system may call out from another
//! address than the one the caller reaches it at.
//! The Call-ID, the From tag and the CSeq may stay from one attempt to the
//! other, as on a proxy's forks (RFC 3261 §16.6).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use callshapes::failover::{FIRST, SECOND};
use sip_message::sdp_stream::first_audio_stream;
use sip_message::sniff::{identity, session_description, Identity};

use crate::out::{Datagram, Fault, Finding};

/// The check these findings are of.
pub const SWITCHED: &str = "switched";

/// A destination's leg: what it was INVITEd by, and its datagrams.
struct Leg<'a> {
    party: SocketAddr,
    invite: &'a Datagram,
    sent: Vec<(&'a Datagram, Identity<'a>)>,
}

impl<'a> Leg<'a> {
    /// The leg `name` of the call `sent`, where the system INVITEd it.
    fn of(sent: &[&'a Datagram], name: &str) -> Option<Self> {
        let sent: Vec<_> =
            sent.iter().filter(|d| d.leg == name).map(|d| (*d, identity(&d.raw))).collect();
        let invite = sent.iter().find(|(_, id)| id.method == Some("INVITE"))?.0;
        Some(Self { party: invite.dst, invite, sent })
    }

    /// The first response of the party to its INVITE whose status `of` holds
    /// for, among those that reached the system.
    fn answered(&self, of: impl Fn(u16) -> bool) -> Option<&'a Datagram> {
        let to_invite = |(d, id): &&(&Datagram, Identity<'_>)| {
            d.src == self.party
                && d.fault != Some(Fault::Dropped)
                && id.cseq_method == Some("INVITE")
                && id.status.is_some_and(&of)
        };
        self.sent.iter().find(to_invite).map(|(d, _)| *d)
    }

    /// The first `method` request the system sent the party.
    fn request(&self, method: &str) -> Option<&'a Datagram> {
        let asks =
            |(d, id): &&(&Datagram, Identity<'_>)| id.method == Some(method) && d.dst == self.party;
        self.sent.iter().find(asks).map(|(d, _)| *d)
    }

    /// Whether the system ended the dialog: a BYE of its own, or a 2xx to the
    /// party's. A party's BYE refused `481` found no dialog left to end.
    fn hung_up(&self) -> bool {
        let took = |(d, id): &(&Datagram, Identity<'_>)| {
            d.dst == self.party
                && id.cseq_method == Some("BYE")
                && id.status.is_some_and(|status| (200..300).contains(&status))
        };
        self.request("BYE").is_some() || self.sent.iter().any(took)
    }
}

/// The caller's leg.
struct Caller<'a> {
    at: SocketAddr,
    invite: &'a Datagram,
    leg: Vec<(&'a Datagram, Identity<'a>)>,
}

impl<'a> Caller<'a> {
    /// The party of the call `sent` that is no destination and INVITEd the
    /// system.
    fn of(sent: &[&'a Datagram]) -> Option<Self> {
        let hers = sent.iter().filter(|d| d.leg != FIRST && d.leg != SECOND);
        let leg: Vec<_> = hers.map(|d| (*d, identity(&d.raw))).collect();
        let invite = leg.iter().find(|(_, id)| id.method == Some("INVITE"))?.0;
        Some(Self { at: invite.src, invite, leg })
    }

    /// The first copy of each message she was sent, one that was lost
    /// included.
    fn told(&self) -> impl Iterator<Item = &(&'a Datagram, Identity<'a>)> {
        let mut seen = HashSet::new();
        self.leg.iter().filter(move |(d, _)| d.dst == self.at && seen.insert(&d.raw))
    }

    /// The messages that reached her.
    fn heard(&self) -> impl Iterator<Item = &(&'a Datagram, Identity<'a>)> {
        self.leg.iter().filter(|(d, _)| d.dst == self.at && d.fault != Some(Fault::Dropped))
    }

    /// The first final to her INVITE that reached her, and when.
    fn answer(&self) -> Option<(u64, &Identity<'a>)> {
        let is_final = |id: &Identity<'_>| {
            id.cseq_method == Some("INVITE") && id.status.is_some_and(|status| status >= 200)
        };
        self.heard().find(|(_, id)| is_final(id)).map(|(d, id)| (d.t_ms, id))
    }

    /// Whether `id` answers an UPDATE she sent before her INVITE's final. A
    /// destination still ringing answers it, whichever the system tries by
    /// then (RFC 3311 §5.2).
    fn answers_early_update(&self, id: &Identity<'_>) -> bool {
        let until = self.answer().map_or(u64::MAX, |(t_ms, _)| t_ms);
        let asked = |(d, ask): &(&Datagram, Identity<'_>)| {
            d.src == self.at
                && d.t_ms <= until
                && ask.method == Some("UPDATE")
                && (ask.cseq, ask.to_tag) == (id.cseq, id.to_tag)
        };
        id.status.is_some() && id.cseq_method == Some("UPDATE") && self.leg.iter().any(asked)
    }

    /// Whether her ACK on the dialog of To tag `tag` reached the system before
    /// either side hung up.
    fn acked(&self, tag: &str) -> bool {
        let up = self.leg.iter().take_while(|(_, id)| id.method != Some("BYE"));
        up.filter(|(d, _)| d.src == self.at && d.fault != Some(Fault::Dropped))
            .any(|(_, id)| id.method == Some("ACK") && id.to_tag == Some(tag))
    }
}

/// Whether the call `sent` moved to its second destination.
pub fn moved(sent: &[Datagram]) -> bool {
    let invited = |d: &Datagram| d.leg == SECOND && identity(&d.raw).method == Some("INVITE");
    sent.iter().any(invited)
}

/// What the system broke on the finished call `sent`, nothing where it never
/// tried the second destination.
pub fn breaches(sent: &[Datagram]) -> Vec<Finding> {
    let mut sent: Vec<&Datagram> = sent.iter().collect();
    sent.sort_by_key(|d| d.t_ms);
    let (Some(first), Some(second)) = (Leg::of(&sent, FIRST), Leg::of(&sent, SECOND)) else {
        return Vec::new();
    };
    let mut found = vec![branch_reused(&first, &second), unreleased(&first)];
    if let Some(caller) = Caller::of(&sent) {
        found.extend([
            tried_after_cancel(&caller, &second),
            stale_media(&caller, &first, &second)
                .or_else(|| left_on_first(&caller, &first, &second)),
            answered_twice(&caller, &first, &second),
        ]);
    }
    found.into_iter().flatten().collect()
}

/// A finding of [`SWITCHED`] at `d`.
fn breach(clause: &str, rule: &str, expected: &str, observed: String, d: &Datagram) -> Finding {
    Finding {
        check: SWITCHED.into(),
        clause: clause.into(),
        rule: Some(rule.into()),
        expected: Some(expected.into()),
        observed: Some(observed),
        at_ms: Some(d.t_ms),
        ..Finding::default()
    }
}

/// The two INVITEs of one Via branch, so of one transaction (RFC 3261
/// §17.1.3).
fn branch_reused(first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    let branch = identity(&second.invite.raw).branch?;
    (identity(&first.invite.raw).branch == Some(branch)).then(|| {
        let observed = format!("both INVITEs under branch {branch}");
        let expected = "a branch of its own for the second INVITE";
        breach("branch_reused", "RFC 3261 §8.1.1.7", expected, observed, second.invite)
    })
}

/// The first destination left up: a 2xx of its own not ACKed, or its dialog
/// not ended by a BYE (RFC 3261 §13.2.2.4, §15), or, once it rang, no final and no CANCEL.
fn unreleased(first: &Leg<'_>) -> Option<Finding> {
    if let Some(answer) = first.answered(|status| (200..300).contains(&status)) {
        let owed = match (first.request("ACK"), first.hung_up()) {
            (None, _) => "ACK",
            (_, false) => "BYE",
            _ => return None,
        };
        let observed = format!("the first destination's 2xx drew no {owed}");
        let expected = "an ACK, and a BYE once the call is over";
        return Some(breach("answer_unreleased", "RFC 3261 §13.2.2.4", expected, observed, answer));
    }
    let rang = first.answered(|status| status < 200)?;
    let ended = first.answered(|status| status >= 300).or(first.request("CANCEL"));
    ended.is_none().then(|| {
        let observed = "the first destination left ringing".to_string();
        breach("not_cancelled", "RFC 3261 §9.1", "a CANCEL to it", observed, rang)
    })
}

/// The second destination tried once the system took the caller's CANCEL,
/// which ends the call she asked for (RFC 3261 §9.2).
fn tried_after_cancel(caller: &Caller<'_>, second: &Leg<'_>) -> Option<Finding> {
    let took = |id: &Identity<'_>| {
        id.cseq_method == Some("CANCEL") && id.status.is_some_and(|s| (200..300).contains(&s))
    };
    let taken = caller.told().find(|(_, id)| took(id))?.0;
    (second.invite.t_ms > taken.t_ms).then(|| {
        let ms = second.invite.t_ms - taken.t_ms;
        let observed = format!("the second destination INVITEd {ms} ms after the CANCEL's 200");
        let expected = "no further destination tried";
        breach("tried_after_cancel", "RFC 3261 §9.2", expected, observed, second.invite)
    })
}

/// When the call became the second destination's: once that one was tried, or
/// once the system hung up on the first where it took the first's 2xx. None
/// where it never did: that 2xx may connect the call.
fn switched_at(first: &Leg<'_>, second: &Leg<'_>) -> Option<u64> {
    match first.answered(|status| (200..300).contains(&status)) {
        Some(_) => first.request("BYE").map(|bye| bye.t_ms),
        None => Some(second.invite.t_ms),
    }
}

/// Where the first destination alone takes its media, neither the caller nor
/// the second one.
fn media_of_first(caller: &Caller<'_>, first: &Leg<'_>, second: &Leg<'_>) -> HashSet<IpAddr> {
    let hers = stated(&caller.leg, caller.at);
    let others = &hers | &stated(&second.sent, second.party);
    &stated(&first.sent, first.party) - &others
}

/// The media addresses `by` states on `leg`.
fn stated(leg: &[(&Datagram, Identity<'_>)], by: SocketAddr) -> HashSet<IpAddr> {
    leg.iter().filter(|(d, _)| d.src == by).filter_map(|(d, _)| media_ip(d)).collect()
}

/// A description the caller is told once the call is the second destination's,
/// naming where the first one alone takes its media, but the answer to an
/// UPDATE of her early dialog.
fn stale_media(caller: &Caller<'_>, first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    let from = switched_at(first, second)?;
    let firsts = media_of_first(caller, first, second);
    let (stale, id) = caller.told().find(|(d, id)| {
        d.t_ms > from
            && media_ip(d).is_some_and(|ip| firsts.contains(&ip))
            && !caller.answers_early_update(id)
    })?;
    let what = id.method.map_or(id.status.unwrap_or_default().to_string(), str::to_string);
    let observed = format!("{what} to the caller naming the first destination's media address");
    let expected = "the description of the destination she talks to";
    Some(breach("stale_media", "RFC 3264 §6", expected, observed, stale))
}

/// The caller confirmed on a call the second destination answered, and never
/// told where that one takes its media: the last description she was sent on
/// her dialog, one lost on its way included, names the first's.
fn left_on_first(caller: &Caller<'_>, first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    second.answered(|status| (200..300).contains(&status))?;
    let (answered_ms, answer) = caller.answer().filter(|(_, id)| id.status < Some(300))?;
    let tag = answer.to_tag?;
    if switched_at(first, second)? > answered_ms || !caller.acked(tag) {
        return None;
    }
    let on_dialog =
        |id: &Identity<'_>| Some(tag) == if id.method.is_some() { id.from_tag } else { id.to_tag };
    let described =
        caller.told().filter(|(d, id)| on_dialog(id) && session_description(&d.raw).is_some());
    let (last, _) = described.last()?;
    let ip = media_ip(last)?;
    media_of_first(caller, first, second).contains(&ip).then(|| {
        let observed = "her last description names the first destination's media address".into();
        let expected = "the second destination's description, in her 2xx, a re-INVITE or an UPDATE";
        breach("left_on_first", "RFC 3264 §8", expected, observed, last)
    })
}

/// The caller's offer answered twice on one dialog: a response to her INVITE
/// naming where the second destination takes its media, under the To tag of an
/// earlier unreliable one naming the first's. She keeps the answer she read
/// first, and talks to the destination that failed (RFC 3261 §13.2.1). A dialog
/// of its own for each destination is owed instead (§12.1.2). A reliable
/// provisional answers the offer for good, and an UPDATE may move the session
/// after it (RFC 3311 §5.1): an answer repeated after one is the RFC audit's.
fn answered_twice(caller: &Caller<'_>, first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    session_description(&caller.invite.raw)?;
    let firsts = stated(&first.sent, first.party);
    let seconds = stated(&second.sent, second.party);
    let mut answered = HashSet::new();
    let (again, id) = caller.heard().find(|(d, id)| {
        let (Some(_), Some("INVITE"), Some(tag)) = (id.status, id.cseq_method, id.to_tag) else {
            return false;
        };
        let Some(ip) = media_ip(d) else { return false };
        if firsts.contains(&ip) && !seconds.contains(&ip) && !id.reliable {
            answered.insert(tag);
        }
        seconds.contains(&ip) && !firsts.contains(&ip) && answered.contains(tag)
    })?;
    let status = id.status.unwrap_or_default();
    let observed = format!("{status} with the second destination's answer on the first's dialog");
    let expected = "a To tag of its own for the second destination";
    Some(breach("answered_twice", "RFC 3261 §13.2.1", expected, observed, again))
}

/// The address the first audio stream `d` describes is received at.
fn media_ip(d: &Datagram) -> Option<IpAddr> {
    first_audio_stream(session_description(&d.raw)?)?.rtp.map(|at| at.ip())
}

#[cfg(test)]
#[path = "switched_tests.rs"]
mod tests;
