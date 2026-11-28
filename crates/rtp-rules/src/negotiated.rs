//! The rules against the signalling: media only between addresses one
//! session's two parties stated (rule 8), none on a direction their latest
//! descriptions closed (rule 9), none before a description stated its
//! addresses or after the session ended (rule 10), and only payload types
//! the receiver's description lists (rule 5).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, RtpFields};

use crate::finding::Findings;
use crate::rule::Kind;
use crate::signalling::{Description, Session, Signalling};

/// An address one party of one session stated, and when it first did.
#[derive(Debug, Clone, Copy)]
struct Statement {
    session: usize,
    party: usize,
    from_ms: u64,
}

/// The two statements a datagram's addresses are read by: its source's and
/// its destination's, by the two parties of one session.
#[derive(Debug, Clone, Copy)]
struct Pair {
    from: Statement,
    to: Statement,
}

impl Pair {
    fn start_ms(self) -> u64 {
        self.from.from_ms.max(self.to.from_ms)
    }
}

/// The signalling of a trace, indexed by the addresses its descriptions
/// state.
#[derive(Debug, Clone)]
pub(crate) struct Negotiated {
    sessions: Vec<Session>,
    stated: BTreeMap<SocketAddr, Vec<Statement>>,
    grace_ms: u64,
}

impl Negotiated {
    pub(crate) fn new(signalling: Signalling, grace_ms: u64) -> Self {
        let mut stated: BTreeMap<SocketAddr, Vec<Statement>> = BTreeMap::new();
        for (session, s) in signalling.sessions.iter().enumerate() {
            for d in s.descriptions() {
                let party = party_of(s, &d.party);
                for at in [d.rtp, d.rtcp].into_iter().flatten() {
                    let list = stated.entry(at).or_default();
                    match list.iter_mut().find(|st| st.session == session && st.party == party) {
                        Some(st) => st.from_ms = st.from_ms.min(d.sent_ms),
                        None => list.push(Statement { session, party, from_ms: d.sent_ms }),
                    }
                }
            }
        }
        Self { sessions: signalling.sessions, stated, grace_ms }
    }

    /// `record` against the signalling; `rtp` its RTP fields, when it is
    /// RTP.
    pub(crate) fn feed(
        &self,
        record: &MediaRecord,
        rtp: Option<&RtpFields>,
        findings: &mut Findings,
    ) {
        let Some(pair) = self.pair(record, findings) else { return };
        let Some(session) = self.sessions.get(pair.from.session) else { return };
        if !self.lifetime(record, pair, session, findings) {
            return;
        }
        if let Some(rtp) = rtp {
            self.direction(record, pair, session, findings);
            self.payload_type(record, rtp, pair, session, findings);
        }
    }

    /// Rule 8: the session whose two parties stated the record's source and
    /// destination, the latest begun by the record's send, else the
    /// earliest.
    fn pair(&self, record: &MediaRecord, findings: &mut Findings) -> Option<Pair> {
        let (from, to) = (self.stated.get(&record.from), self.stated.get(&record.to));
        for (at, side, stated) in [(record.from, "from", from), (record.to, "to", to)] {
            if stated.is_none() {
                findings.note(Kind::AddressUnstated, record, || {
                    format!("{side} {at}, which no description states")
                });
            }
        }
        let (from, to) = (from?, to?);
        let pairs = from.iter().flat_map(|f| {
            to.iter()
                .filter(move |t| t.session == f.session && t.party != f.party)
                .map(move |t| Pair { from: *f, to: *t })
        });
        let begun =
            pairs.clone().filter(|p| p.start_ms() <= record.at_ms).max_by_key(|p| p.start_ms());
        let pair = begun.or_else(|| pairs.min_by_key(|p| p.start_ms()));
        if pair.is_none() {
            let (from, to) = (record.from, record.to);
            findings.note(Kind::AddressUnpaired, record, || {
                format!("from {from} to {to}, which no session's two parties stated")
            });
        }
        pair
    }

    /// Rule 10: sent once both addresses were stated and before the
    /// session's end and grace; whether the record is within.
    fn lifetime(
        &self,
        record: &MediaRecord,
        pair: Pair,
        session: &Session,
        findings: &mut Findings,
    ) -> bool {
        let at = record.at_ms;
        for (address, st) in [(record.from, pair.from), (record.to, pair.to)] {
            if at < st.from_ms {
                let stated = st.from_ms;
                findings.note(Kind::BeforeDescription, record, || {
                    format!("sent at {at} ms, before {address} was stated at {stated} ms")
                });
                return false;
            }
        }
        let Some(ended) = session
            .ended
            .as_ref()
            .map(|e| e.at.known_ms())
            .filter(|e| at > e.saturating_add(self.grace_ms))
        else {
            return true;
        };
        let after = at.saturating_sub(ended);
        findings
            .note(Kind::AfterEnd, record, || format!("sent {after} ms after the session ended"));
        false
    }

    /// Rule 9: the sender's latest description sends, the receiver's latest
    /// known one receives, at the send and a grace before it.
    fn direction(
        &self,
        record: &MediaRecord,
        pair: Pair,
        session: &Session,
        findings: &mut Findings,
    ) {
        let closed = |at: u64| -> Option<String> {
            let sender = latest(session, pair.from.party, at, |d| d.sent_ms)?;
            if !sender.direction.sends() {
                return Some(format!("its source's description is {}", sender.direction.token()));
            }
            let taker = latest(session, pair.to.party, at, Description::known_ms)?;
            if taker.rtp.is_none() {
                return Some("its taker's description states no address".to_string());
            }
            (!taker.direction.receives())
                .then(|| format!("its taker's description is {}", taker.direction.token()))
        };
        let earlier = record.at_ms.saturating_sub(self.grace_ms);
        if let (Some(why), Some(_)) = (closed(record.at_ms), closed(earlier)) {
            let (from, to) = (record.from, record.to);
            findings.note(Kind::DirectionClosed, record, || format!("{from} to {to}: {why}"));
        }
    }

    /// Rule 5: a payload type the taker's latest known description lists,
    /// or the one before it within the grace.
    fn payload_type(
        &self,
        record: &MediaRecord,
        rtp: &RtpFields,
        pair: Pair,
        session: &Session,
        findings: &mut Findings,
    ) {
        let lists = |at: u64| {
            latest(session, pair.to.party, at, Description::known_ms).is_none_or(|d| {
                d.payload_types.is_empty() || d.payload_types.contains(&rtp.payload_type)
            })
        };
        if lists(record.at_ms) || lists(record.at_ms.saturating_sub(self.grace_ms)) {
            return;
        }
        let (pt, to) = (rtp.payload_type.get(), record.to);
        findings.note(Kind::PayloadTypeOutside, record, || {
            format!("payload type {pt} to {to}, which its description does not list")
        });
    }
}

/// The latest description of `party` in `session` whose instant by `when`
/// is at or before `at`.
fn latest(
    session: &Session,
    party: usize,
    at: u64,
    when: impl Fn(&Description) -> u64,
) -> Option<&Description> {
    session
        .descriptions()
        .filter(|d| party_of(session, &d.party) == party && when(d) <= at)
        .max_by_key(|d| when(d))
}

/// The position of `name`'s first description in `session`: the id the
/// statements name a party by.
fn party_of(session: &Session, name: &str) -> usize {
    session.descriptions().position(|d| d.party == name).unwrap_or_default()
}
