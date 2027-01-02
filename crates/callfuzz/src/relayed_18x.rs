//! Each 18x a destination sent reaches the caller (RFC 3261 §16.7 step 5),
//! judged on a call's wire alone, at the system ([`judge`]). A lane judges the
//! calls whose system was asked neither to hide nor to change an 18x.
//!
//! A reliable 18x (RFC 3262) is owed on every network, and so is any 18x of a
//! call that lost no datagram. An unreliable one nobody repeats: on a call that
//! lost a datagram it is held to the run's share ([`Tolerated`]). An 18x the
//! network lost on either side of the system was relayed as far as the system
//! could, and is never one missing.

use std::collections::HashSet;
use std::net::SocketAddr;

use sip_message::sniff::{identity, Identity};

use crate::out::{Datagram, Fault, Finding};

/// The check these findings are of.
pub const RELAYED_18X: &str = "relayed_18x";

/// The share of a run's owed unreliable 18x, percent, its lossy calls may
/// miss.
const SHARE_PCT: u64 = 2;
/// The missing ones that fail no run, whatever their share.
const FLOOR: usize = 2;

/// What the system was asked to do with the 18x of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// Relay each as it comes.
    Each,
    /// Hide or change some: one of its own at least reaches a caller whose
    /// destination rings.
    One,
}

/// What the 18x of one call showed.
#[derive(Debug, Clone, Default)]
pub struct Relayed {
    /// The 18x owed to the caller, relayed or not.
    pub owed: u64,
    /// The missing ones the call fails for.
    pub breaches: Vec<Finding>,
    /// The unreliable ones of a call that lost a datagram.
    pub tolerated: Tolerated,
}

/// The unreliable 18x of a run's calls that lost a datagram: how many were
/// owed, and a finding for each one the system never relayed.
#[derive(Debug, Clone, Default)]
pub struct Tolerated {
    pub owed: u64,
    pub missing: Vec<Finding>,
}

impl Tolerated {
    /// These and the ones of another call.
    pub fn add(&mut self, other: Tolerated) {
        self.owed += other.owed;
        self.missing.extend(other.missing);
    }

    /// How many a run tolerated, as it states it.
    pub fn line(&self) -> String {
        String::new()
    }

    /// What the run of `calls` calls fails for: nothing while the missing ones
    /// stay within the share tolerated, every one of them past it.
    pub fn breaches(self, _calls: u64) -> Vec<Finding> {
        let missing = self.missing.len();
        if missing <= FLOOR || missing as u64 * 100 <= self.owed * SHARE_PCT {
            return Vec::new();
        }
        let share = format!("{missing} of {} on the calls that lost a datagram", self.owed);
        let of_run = |f: Finding| Finding {
            clause: "unrelayed_share".into(),
            observed: f.observed.map(|observed| format!("{observed}; {share}")),
            ..f
        };
        self.missing.into_iter().map(of_run).collect()
    }
}

/// What the system at `sut` did with the 18x of the finished call `sent`, a
/// datagram taking `transit_ms` from one end to the other.
pub fn judge(sent: &[Datagram], sut: SocketAddr, transit_ms: u64, asked: Asked) -> Relayed {
    if asked == Asked::One {
        return Relayed::default();
    }
    let Some(call) = Call::of(sent, sut, transit_ms) else { return Relayed::default() };
    let lossy = sent.iter().any(|d| d.fault == Some(Fault::Dropped));
    let (kept, relayed) = call.kept();
    let missing: Vec<Ringing<'_>> = kept.into_iter().filter(|r| call.owes(r)).collect();
    let mut out = Relayed { owed: (relayed.len() + missing.len()) as u64, ..Relayed::default() };
    if lossy {
        let unreliable = relayed.iter().chain(&missing).filter(|r| !r.reliable());
        out.tolerated.owed = unreliable.count() as u64;
    }
    for ringing in missing {
        match (ringing.reliable(), lossy) {
            (true, _) => out.breaches.push(breach("reliable_unrelayed", &ringing)),
            (false, false) => out.breaches.push(breach("unrelayed", &ringing)),
            (false, true) => out.tolerated.missing.push(breach("unrelayed", &ringing)),
        }
    }
    out
}

/// A finding of [`RELAYED_18X`] on the `ringing` the system kept.
fn breach(clause: &str, ringing: &Ringing<'_>) -> Finding {
    let status = ringing.id.status.unwrap_or_default();
    Finding {
        check: RELAYED_18X.into(),
        clause: clause.into(),
        rule: Some("RFC 3261 §16.7".into()),
        expected: Some("relayed to the caller".into()),
        observed: Some(format!("{}'s {status} never left for the caller", ringing.first.leg)),
        at_ms: Some(ringing.first.t_ms),
        ..Finding::default()
    }
}

/// An 18x a destination sent, the copies of it that reached the system.
struct Ringing<'a> {
    first: &'a Datagram,
    /// The place in the call of the first copy on time, none where the
    /// network held each of them.
    on_time: Option<usize>,
    id: Identity<'a>,
}

impl Ringing<'_> {
    fn reliable(&self) -> bool {
        self.id.reliable
    }
}

/// A call's wire at the system, in time order.
struct Call<'a> {
    sut: SocketAddr,
    transit_ms: u64,
    sent: Vec<(&'a Datagram, Identity<'a>)>,
    /// The branch of the caller's INVITE, which every response to it states
    /// (RFC 3261 §17.1.3).
    hers: &'a str,
}

impl<'a> Call<'a> {
    /// The call `sent`, its first INVITE to the system the caller's.
    fn of(sent: &'a [Datagram], sut: SocketAddr, transit_ms: u64) -> Option<Self> {
        let mut sent: Vec<_> = sent.iter().map(|d| (d, identity(&d.raw))).collect();
        sent.sort_by_key(|(d, _)| d.t_ms);
        let invite = sent.iter().find(|(d, id)| d.dst == sut && id.method == Some("INVITE"))?;
        let hers = invite.1.branch?;
        Some(Self { sut, transit_ms, sent, hers })
    }

    /// The 18x the destinations sent: the ones the system kept, and the ones
    /// it relayed. Each 18x the caller was sent is the last that came before
    /// it of those of its status and its reliability.
    fn kept(&self) -> (Vec<Ringing<'a>>, Vec<Ringing<'a>>) {
        let (mut kept, mut relayed) = (self.ringings(), Vec::new());
        for (d, id) in self.told() {
            let alike = |r: &Ringing<'_>| {
                (r.id.status, r.id.reliable) == (id.status, id.reliable)
                    && r.first.t_ms + self.transit_ms <= d.t_ms
            };
            if let Some(at) = kept.iter().rposition(alike) {
                relayed.push(kept.remove(at));
            }
        }
        (kept, relayed)
    }

    /// Each 18x the system sent the caller, its first copy, one the network
    /// lost included.
    fn told(&self) -> impl Iterator<Item = &(&'a Datagram, Identity<'a>)> {
        let mut seen = HashSet::new();
        self.sent.iter().filter(move |(d, id)| {
            d.src == self.sut && id.branch == Some(self.hers) && is_18x(id) && seen.insert(&d.raw)
        })
    }

    /// Each 18x of a destination that reached the system, in order.
    fn ringings(&self) -> Vec<Ringing<'a>> {
        let mut ringings: Vec<Ringing<'a>> = Vec::new();
        for (at, (d, id)) in self.sent.iter().enumerate() {
            if d.dst != self.sut || d.fault == Some(Fault::Dropped) || !is_18x(id) {
                continue;
            }
            let on_time = (d.fault != Some(Fault::Late)).then_some(at);
            match ringings.iter_mut().find(|r| r.first.raw == d.raw) {
                Some(known) => known.on_time = known.on_time.or(on_time),
                None => ringings.push(Ringing { first: d, on_time, id: *id }),
            }
        }
        ringings
    }

    /// Whether `ringing` came to the system on time and in turn: ahead of its
    /// destination's final, of the system's CANCEL to it and of the caller's
    /// final.
    fn owes(&self, ringing: &Ringing<'_>) -> bool {
        let Some(at) = ringing.on_time else { return false };
        let came_ms = self.sent[at].0.t_ms + self.transit_ms;
        let refused = self.sent[..at].iter().any(|(d, id)| {
            d.dst == self.sut
                && d.fault != Some(Fault::Dropped)
                && id.branch == ringing.id.branch
                && is_final(id)
        });
        let given_up = self.sent.iter().take_while(|(d, _)| d.t_ms <= came_ms).any(|(d, id)| {
            let cancel = id.method == Some("CANCEL") && id.branch == ringing.id.branch;
            d.src == self.sut && (cancel || (id.branch == Some(self.hers) && is_final(id)))
        });
        !refused && !given_up
    }
}

/// Whether `id` is an 18x of an INVITE.
fn is_18x(id: &Identity<'_>) -> bool {
    id.cseq_method == Some("INVITE") && id.status.is_some_and(|s| (101..200).contains(&s))
}

/// Whether `id` is a final of an INVITE.
fn is_final(id: &Identity<'_>) -> bool {
    id.cseq_method == Some("INVITE") && id.status.is_some_and(|s| s >= 200)
}

#[cfg(test)]
#[path = "relayed_18x_tests.rs"]
mod tests;
