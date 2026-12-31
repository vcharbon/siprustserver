//! What the messages of the calls of one step tell of them.

use std::collections::{BTreeSet, HashSet};
use std::ops::Range;

use sip_message::sniff;

use super::place::Placed;
use super::Refused;
use crate::out::{Datagram, Fault, Finding};

/// The requests that carry a call from its INVITE to its end.
const OF_THE_CALL: [&str; 4] = ["ACK", "BYE", "CANCEL", "PRACK"];

/// What the messages of a call state of it, up to its answer and from it on; of
/// some calls, the most any of them shows. A message sent again, and one that
/// never crossed, count for nothing but `sent`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Wire {
    /// From the first message to the answer, or to the end where none came.
    pub ring_ms: u64,
    /// From the answer to the end: the first BYE, and before an answer the
    /// first CANCEL too; the last message where neither was sent.
    pub talk_ms: u64,
    /// The datagrams the system under test took or sent on any leg.
    pub before: u64,
    pub after: u64,
    pub answered: bool,
    /// The requests its parties sent.
    pub sent: BTreeSet<String>,
    /// The ringings its callees sent, and those that reached its caller.
    pub rings: u64,
    pub heard: u64,
    /// The requests its parties sent inside it, those of [`OF_THE_CALL`] left
    /// out.
    pub requests: u64,
    /// The INFOs its parties sent, and those of them that a 2xx answered before
    /// one was not.
    pub infos: u64,
    pub taken: u64,
}

impl Wire {
    /// The calls of `placed` that show `sig`, each measured.
    pub(super) fn failing(placed: &Placed, sig: &str) -> Result<Vec<Self>, Refused> {
        let shows = |call: &str| {
            let shows = |f: &Finding| f.sig == sig && f.call_id.as_deref() == Some(call);
            placed.findings.iter().any(shows)
        };
        let log = placed.log()?;
        let calls = log.calls.iter().filter(|(call, _)| shows(call));
        Ok(calls.map(|(_, datagrams)| Self::of_call(datagrams)).collect())
    }

    /// Every call of `placed`, measured.
    pub(super) fn all(placed: &Placed) -> Result<Vec<Self>, Refused> {
        Ok(placed.log()?.calls.values().map(|datagrams| Self::of_call(datagrams)).collect())
    }

    /// The most of `calls`; none where there is no call.
    pub(super) fn most(calls: &[Self]) -> Option<Self> {
        calls.iter().cloned().reduce(Self::or_more)
    }

    fn or_more(self, other: Self) -> Self {
        Self {
            ring_ms: self.ring_ms.max(other.ring_ms),
            talk_ms: self.talk_ms.max(other.talk_ms),
            before: self.before.max(other.before),
            after: self.after.max(other.after),
            answered: self.answered || other.answered,
            sent: &self.sent | &other.sent,
            rings: self.rings.max(other.rings),
            heard: self.heard.max(other.heard),
            requests: self.requests.max(other.requests),
            infos: self.infos.max(other.infos),
            taken: self.taken.max(other.taken),
        }
    }

    pub(super) fn of_call(datagrams: &[Datagram]) -> Self {
        let parties = Parties(datagrams);
        let requests = datagrams.iter().filter(|d| parties.sent(d));
        let sent = requests.filter_map(|d| sniff::req_method(&d.raw)).collect();
        let crossed = crossed_once(datagrams);
        let (Some(first), Some(last)) = (crossed.first(), crossed.last()) else {
            return Self { sent, ..Self::default() };
        };
        let answer = crossed.iter().position(|d| answers(d, "INVITE", 200..300));
        let ends = |d: &&&Datagram| {
            let method = sniff::req_method(&d.raw);
            let method = method.as_deref();
            method == Some("BYE") || (answer.is_none() && method == Some("CANCEL"))
        };
        let end = crossed[answer.unwrap_or(0)..].iter().find(ends).unwrap_or(last).t_ms;
        let answered_at = answer.map_or(end, |n| crossed[n].t_ms);
        let before = answer.unwrap_or(crossed.len());
        let count =
            |of: &dyn Fn(&Datagram) -> bool| crossed.iter().filter(|d| of(d)).count() as u64;
        let ringing = |d: &Datagram| answers(d, "INVITE", 101..200);
        let inside = |d: &Datagram| {
            let method = sniff::req_method(&d.raw).filter(|_| parties.sent(d));
            method.is_some_and(|method| !OF_THE_CALL.contains(&method.as_str()))
        };
        let infos = parties.infos(&crossed);
        Self {
            ring_ms: answered_at.saturating_sub(first.t_ms),
            talk_ms: end.saturating_sub(answered_at),
            before: before as u64,
            after: (crossed.len() - before) as u64,
            answered: answer.is_some(),
            sent,
            rings: count(&|d| ringing(d) && parties.sent(d)),
            heard: count(&|d| ringing(d) && d.dst == first.src),
            requests: count(&inside).saturating_sub(1),
            infos: infos.len() as u64,
            taken: infos.iter().take_while(|taken| **taken).count() as u64,
        }
    }

    pub(super) fn messages(&self) -> u64 {
        self.before + self.after
    }
}

/// The `datagrams` that crossed, without the bytes that went the same way
/// before. A ringing of no reliability is never sent again by itself (RFC 3261
/// §17.2.1): each stands.
fn crossed_once(datagrams: &[Datagram]) -> Vec<&Datagram> {
    let mut seen = HashSet::new();
    let ringing =
        |d: &Datagram| answers(d, "INVITE", 101..200) && !sniff::has_header(&d.raw, "RSeq");
    let crossed = datagrams.iter().filter(|d| d.fault != Some(Fault::Dropped));
    crossed.filter(|d| seen.insert((d.src, d.dst, &d.raw)) || ringing(d)).collect()
}

/// Whether `d` answers a request of `method` with a status of `range`.
fn answers(d: &Datagram, method: &str, range: Range<u16>) -> bool {
    sniff::resp_status(&d.raw).is_some_and(|status| range.contains(&status))
        && sniff::cseq_method_token(&d.raw).is_some_and(|of| of == method)
}

/// Who sent the datagrams of a call: its caller the first of them, and the
/// first of any leg but its own went to a callee.
struct Parties<'a>(&'a [Datagram]);

impl Parties<'_> {
    /// Whether a party sent `d`, not the system under test.
    fn sent(&self, d: &Datagram) -> bool {
        let caller = self.0.first().map(|d| d.src);
        let first = self.0.iter().find(|of| of.leg == d.leg);
        first.is_some_and(|first| {
            d.src == if Some(first.src) == caller { first.src } else { first.dst }
        })
    }

    /// Whether a 2xx came back to each INFO a party sent in `crossed`, in their
    /// order.
    fn infos(&self, crossed: &[&Datagram]) -> Vec<bool> {
        let sent = crossed.iter().filter(|d| {
            self.sent(d) && sniff::req_method(&d.raw).is_some_and(|method| method == "INFO")
        });
        let taken = |info: &&Datagram| {
            crossed.iter().any(|d| {
                d.dst == info.src
                    && answers(d, "INFO", 200..300)
                    && sniff::cseq_number(&d.raw) == sniff::cseq_number(&info.raw)
            })
        };
        sent.map(taken).collect()
    }
}

#[cfg(test)]
mod tests;
