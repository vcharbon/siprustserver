//! What a call's SIP negotiated for its media, as the media rules read it.
//! Each hop of its legs is read into a session of its own by
//! `media-signalling`, a message known at its capture instant. An exchange
//! a hop of the chain copies from the hop it was dialled from (the same
//! offer and outcome, stating the same addresses, as a proxy forwards them,
//! to each branch where it forks) is that hop's exchange, not one more:
//! it is read once, at the earliest instant
//! the capture saw each of its messages. A hop whose opening the capture
//! misses is a session whose opening is unseen.

use std::collections::{BTreeMap, BTreeSet};

use media_signalling::{Message, Reading};
use rtp_rules::{Exchange, Formats, Instants, Outcome, Session, Signalling};

use super::chain::{steps, HopKey, Link};
use crate::flow::{CallGroup, FlowLeg};

/// One exchange of one hop: the hop and its index in the hop's session.
type ExchangeKey = (HopKey, usize);

/// Each hop of a call read into a session of its own, and the formats the
/// descriptions bind.
#[derive(Debug, Clone)]
pub(super) struct Hops {
    pub sessions: BTreeMap<HopKey, Session>,
    pub formats: Formats,
}

/// The hops of `group`'s legs, each read into its own session; `None` when
/// no message of them carries a description.
pub(super) fn read(legs: &[FlowLeg], group: &CallGroup) -> Option<Hops> {
    let mut reading: Reading<HopKey> = Reading::new();
    for &leg in &group.legs {
        let Some(flow_leg) = legs.get(leg) else { continue };
        for m in flow_leg.msgs.iter().filter(|m| !m.retx) {
            let at = Instants { sent_ms: m.ts_us / 1_000, delivered_ms: None };
            reading.feed((leg, m.hop), &Message { raw: m.raw(), at });
        }
    }
    let (sessions, formats) = reading.finish_by_session()?;
    Some(Hops { sessions, formats })
}

impl Hops {
    /// The session of the hop `link` names.
    pub(super) fn of(&self, link: &Link) -> Option<&Session> {
        self.sessions.get(&link.key())
    }

    /// The sessions the rules read, ordered by hop: each hop's exchanges
    /// but those it copies from the hop it was dialled from on `chain`, a
    /// copied one at the earliest instants of its copies; a hop not on
    /// `chain` a session whose opening is unseen.
    pub(super) fn signalling(&self, chain: &[Link]) -> Signalling {
        let mut sessions = self.sessions.clone();
        let mut owner: BTreeMap<ExchangeKey, ExchangeKey> = BTreeMap::new();
        let mut copied: BTreeSet<ExchangeKey> = BTreeSet::new();
        for (near, far) in self.dialled_from(chain) {
            let (Some(near_session), Some(far_session)) = (self.of(near), self.of(far)) else {
                continue;
            };
            for (j, i) in copies(near_session, far_session) {
                let first = owner.get(&(near.key(), i)).copied().unwrap_or((near.key(), i));
                owner.insert((far.key(), j), first);
                copied.insert((far.key(), j));
                let (Some(copy), Some(read)) = (
                    far_session.exchanges.get(j),
                    sessions.get_mut(&first.0).and_then(|s| s.exchanges.get_mut(first.1)),
                ) else {
                    continue;
                };
                earliest(read, copy);
            }
        }
        let on_chain: BTreeSet<HopKey> = chain.iter().map(Link::key).collect();
        let sessions = sessions
            .into_iter()
            .map(|(key, mut session)| {
                let exchanges = std::mem::take(&mut session.exchanges).into_iter().enumerate();
                session.exchanges = exchanges
                    .filter(|(at, _)| !copied.contains(&(key, *at)))
                    .map(|(_, e)| e)
                    .collect();
                session.opening_unseen = !on_chain.contains(&key);
                session
            })
            .filter(|s| !s.exchanges.is_empty())
            .collect();
        Signalling { sessions }
    }

    /// Each hop of `chain` after the first with the hop it was dialled
    /// from: the latest hop before it on `chain` one of whose exchanges it
    /// copies, else the one right before it. A proxy that forks dials each
    /// branch from the hop it took the INVITE on, so a later branch's hop
    /// copies that hop's exchanges, not an earlier branch's.
    fn dialled_from<'c>(&self, chain: &'c [Link]) -> Vec<(&'c Link, &'c Link)> {
        let copied_from = |near: &Link, far: &Link| match (self.of(near), self.of(far)) {
            (Some(near), Some(far)) => !copies(near, far).is_empty(),
            _ => false,
        };
        steps(chain)
            .enumerate()
            .map(|(at, (before, far))| {
                let mut earlier = chain.iter().take(at.saturating_add(1)).rev();
                let near = earlier.find(|near| copied_from(near, far));
                (near.unwrap_or(before), far)
            })
            .collect()
    }
}

/// The exchanges of `far` that copy one of `near`, in order, each with the
/// index of the one it copies: the first of `near` after the last copied
/// that offers and ends the same.
fn copies(near: &Session, far: &Session) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut from = 0usize;
    for (j, exchange) in far.exchanges.iter().enumerate() {
        let copied = near.exchanges.iter().enumerate().skip(from).find(|(_, n)| same(n, exchange));
        if let Some((i, _)) = copied {
            found.push((j, i));
            from = i.saturating_add(1);
        }
    }
    found
}

/// Whether `a` and `b` are one exchange carried on two hops: the same
/// offered stream, and the same outcome.
fn same(a: &Exchange, b: &Exchange) -> bool {
    let stream = |d: &rtp_rules::Description| (d.rtp, d.rtcp, d.direction, d.payload_types.clone());
    let outcomes = match (&a.outcome, &b.outcome) {
        (Outcome::Answered(x), Outcome::Answered(y)) => stream(x) == stream(y),
        (Outcome::Refused(_), Outcome::Refused(_)) | (Outcome::Pending, Outcome::Pending) => true,
        _ => false,
    };
    outcomes && stream(&a.offer) == stream(&b.offer)
}

/// `read` with each of its messages at the earlier of its instant and its
/// copy's in `copy`.
fn earliest(read: &mut Exchange, copy: &Exchange) {
    read.offer.sent_ms = read.offer.sent_ms.min(copy.offer.sent_ms);
    match (&mut read.outcome, &copy.outcome) {
        (Outcome::Answered(answer), Outcome::Answered(copied)) => {
            answer.sent_ms = answer.sent_ms.min(copied.sent_ms);
        }
        (Outcome::Refused(at), Outcome::Refused(copied)) => {
            at.sent_ms = at.sent_ms.min(copied.sent_ms);
        }
        _ => {}
    }
}
