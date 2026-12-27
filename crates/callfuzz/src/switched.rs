//! What a system owes the parties of a call it moved from its first
//! destination to its second, judged on their wire alone ([`breaches`]): a
//! transaction of its own per attempt, the first destination released, and
//! nothing of it in what the caller is told afterwards. The final the caller
//! gets, and each dialog she sees, are the scenario's and the RFC audit's.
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
    let found = [
        branch_reused(&first, &second),
        unreleased(&first),
        stale_media(&sent, &first, &second),
        answered_twice(&sent, &first, &second),
    ];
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

/// A description the caller is told once the second destination was tried,
/// naming where the first one takes its media, which neither she nor the
/// second one stated. The first destination's own 2xx may connect the call
/// until the system hangs up on it.
fn stale_media(sent: &[&Datagram], first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    let taken = first.answered(|status| (200..300).contains(&status)).is_some();
    let from = match first.request("BYE").filter(|_| taken) {
        None if taken => return None,
        hung_up => hung_up.map_or(second.invite.t_ms, |bye| bye.t_ms),
    };
    let stated = |by: &dyn Fn(&Datagram) -> bool| -> HashSet<IpAddr> {
        sent.iter().filter(|d| by(d)).filter_map(|d| media_ip(d)).collect()
    };
    let is_callers = |d: &Datagram| d.leg != FIRST && d.leg != SECOND;
    let sut = first.invite.src;
    let others = stated(&|d| d.src == second.party || is_callers(d) && d.dst == sut);
    let firsts = &stated(&|d| d.src == first.party) - &others;
    let mut told = HashSet::new();
    let stale = sent.iter().find(|d| {
        is_callers(d)
            && d.src == sut
            && told.insert(&d.raw)
            && d.t_ms > from
            && media_ip(d).is_some_and(|ip| firsts.contains(&ip))
    })?;
    let id = identity(&stale.raw);
    let what = id.method.map_or(id.status.unwrap_or_default().to_string(), str::to_string);
    let observed = format!("{what} to the caller naming the first destination's media address");
    let expected = "the description of the destination she talks to";
    Some(breach("stale_media", "RFC 3264 §6", expected, observed, stale))
}

/// The caller's offer answered twice on one dialog: a response to her INVITE
/// naming where the second destination takes its media, under the To tag of an
/// earlier one naming the first's. She keeps the answer she read first, and
/// talks to the destination that failed (RFC 3261 §13.2.1). A dialog of its
/// own for each destination is owed instead (§12.1.2).
fn answered_twice(sent: &[&Datagram], first: &Leg<'_>, second: &Leg<'_>) -> Option<Finding> {
    let sut = first.invite.src;
    let to_caller = |d: &Datagram| d.leg != FIRST && d.leg != SECOND && d.src == sut;
    let caller = sent.iter().find(|d| to_caller(d))?.dst;
    let invite = sent.iter().find(|d| d.src == caller && identity(&d.raw).method.is_some())?;
    session_description(&invite.raw)?;
    let stated = |by: SocketAddr| -> HashSet<IpAddr> {
        sent.iter().filter(|d| d.src == by).filter_map(|d| media_ip(d)).collect()
    };
    let (firsts, seconds) = (stated(first.party), stated(second.party));
    let mut answered = HashSet::new();
    let again =
        sent.iter().filter(|d| to_caller(d) && d.fault != Some(Fault::Dropped)).find(|d| {
            let id = identity(&d.raw);
            let (Some(_), Some("INVITE"), Some(tag)) = (id.status, id.cseq_method, id.to_tag)
            else {
                return false;
            };
            let Some(ip) = media_ip(d) else { return false };
            if firsts.contains(&ip) && !seconds.contains(&ip) {
                answered.insert(tag);
            }
            seconds.contains(&ip) && !firsts.contains(&ip) && answered.contains(tag)
        })?;
    let status = identity(&again.raw).status.unwrap_or_default();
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
