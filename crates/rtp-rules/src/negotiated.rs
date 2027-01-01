//! The rules against the signalling, each packet judged by what its sender
//! knew at its send: media only between addresses one session's two ends
//! hold in force (rule 8), none on a direction their exchange closed (rule
//! 9), none before an exchange held for the sender or after the session
//! ended for it (rule 10), and only payload types the receiver's
//! description lists (rule 5).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, RtpFields};

use crate::finding::Findings;
use crate::rule::Kind;
use crate::session_view::{End, SessionView};
use crate::signalling::{Description, Signalling};

/// The millisecond a trace's instants are rounded to (ADR-0082 §10).
const ROUNDED_MS: u64 = 1;

/// The session and the end of it a packet's sender is.
#[derive(Debug, Clone, Copy)]
struct Sender {
    session: usize,
    end: usize,
}

/// The signalling of a trace: each session as each of its ends knows it,
/// and the addresses every description states.
#[derive(Debug, Clone)]
pub(crate) struct Negotiated {
    views: Vec<SessionView>,
    stated: BTreeSet<SocketAddr>,
    /// Per address, the ends that state it as their own.
    owners: BTreeMap<SocketAddr, Vec<Sender>>,
    /// Per address only sessions whose opening the trace misses state, the
    /// instant its media is judged from; `None`, never.
    unseen: BTreeMap<SocketAddr, Option<u64>>,
    grace_ms: u64,
}

impl Negotiated {
    pub(crate) fn new(signalling: Signalling, grace_ms: u64) -> Self {
        let mut stated = BTreeSet::new();
        let mut owners: BTreeMap<SocketAddr, Vec<Sender>> = BTreeMap::new();
        let mut unseen: BTreeMap<SocketAddr, Option<u64>> = BTreeMap::new();
        let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
        let mut views = Vec::new();
        for (session, s) in signalling.sessions.iter().enumerate() {
            let addresses = s.descriptions().flat_map(|d| [d.rtp, d.rtcp]).flatten();
            if s.opening_unseen {
                let from = s.judged_from_ms();
                for at in addresses.clone() {
                    let judged = unseen.entry(at).or_insert(from);
                    *judged = later(*judged, from);
                }
            } else {
                seen.extend(addresses.clone());
            }
            stated.extend(addresses);
            let view = SessionView::new(s, grace_ms);
            for (end, e) in view.ends().iter().enumerate() {
                for at in e.own_addresses() {
                    let list = owners.entry(at).or_default();
                    list.push(Sender { session, end });
                }
            }
            views.push(view);
        }
        unseen.retain(|at, _| !seen.contains(at));
        Self { views, stated, owners, unseen, grace_ms }
    }

    /// Whether `record` precedes what the trace shows of a session whose
    /// opening it misses, a session stating its source or destination: no
    /// rule against the signalling judges it.
    fn before_seen(&self, record: &MediaRecord) -> bool {
        [record.from, record.to].iter().filter_map(|at| self.unseen.get(at)).any(
            |from| match from {
                Some(from_ms) => record.at_ms < *from_ms,
                None => true,
            },
        )
    }

    /// `record` against the signalling; `rtp` its RTP fields, when it is
    /// RTP. An element's copy (`copy`) is judged by its addresses and its
    /// payload type, not by rules 9 and 10 again: its sender is the party it
    /// copies, judged on its own hop. A record before what the trace shows
    /// of a session whose opening it misses is not judged. Whether the
    /// record passed rules 8 to 10.
    pub(crate) fn feed(
        &self,
        record: &MediaRecord,
        rtp: Option<&RtpFields>,
        copy: bool,
        findings: &mut Findings,
    ) -> bool {
        if self.before_seen(record) {
            return false;
        }
        let Some((sender, view)) = self.sender(record, findings) else { return false };
        let Some(end) = view.ends().get(sender.end) else { return false };
        if !copy && !self.lifetime(record, view, end, findings) {
            return false;
        }
        if !self.address(record, end, findings) {
            return false;
        }
        let Some(rtp) = rtp else { return true };
        let open = copy || self.direction(record, view, end, findings);
        self.payload_type(record, rtp, view, end, findings);
        open
    }

    /// Whether an element owes forwarding a packet `from` its sender that
    /// reached its `port` at `at_ms`, out of `pair`: both are its own ends
    /// of sessions that hold for them then, each by an exchange its offerer
    /// follows ([`Negotiated::followed_ends_of`]), with no exchange under
    /// way and not ended past the grace, the sender is the peer in force for
    /// `port`'s end, and `pair`'s exchange in force sends to a peer that
    /// receives.
    pub(crate) fn owes(
        &self,
        from: SocketAddr,
        port: SocketAddr,
        pair: Option<SocketAddr>,
        at_ms: u64,
    ) -> bool {
        let Some(pair) = pair else { return false };
        let holds = |at: SocketAddr, in_force: &dyn Fn(&Description, &Description) -> bool| {
            self.followed_ends_of(at, at_ms).any(|(view, end)| {
                self.live(view, end, at_ms)
                    && view.settled_at(at_ms, self.grace_ms)
                    && view.in_force(end, at_ms).is_some_and(|(own, peer)| in_force(own, peer))
            })
        };
        let takes_from_sender = |_: &Description, peer: &Description| peer.states(from);
        let sends = |own: &Description, peer: &Description| {
            own.direction.sends() && peer.rtp.is_some() && peer.direction.receives()
        };
        holds(port, &takes_from_sender) && holds(pair, &sends)
    }

    /// Whether a packet that reached the element's `port` at `at_ms`, out of
    /// `pair`, reached it toward a closed direction: both ends live, and
    /// `pair`'s exchange in force then, or `ROUNDED_MS` before, one its
    /// offerer follows then ([`Negotiated::followed_ends_of`]), does not
    /// send to a peer that receives.
    pub(crate) fn withholds(&self, port: SocketAddr, pair: Option<SocketAddr>, at_ms: u64) -> bool {
        let Some(pair) = pair else { return false };
        let earlier = at_ms.saturating_sub(ROUNDED_MS);
        let closed = |view: &SessionView, end: &End, at: u64| {
            view.followed(end, at)
                && view.in_force(end, at).is_some_and(|(own, peer)| {
                    !(own.direction.sends() && peer.direction.receives())
                })
        };
        let live =
            self.followed_ends_of(port, at_ms).any(|(view, end)| self.live(view, end, at_ms));
        live && self.ends_of(pair).any(|(view, end)| {
            self.live(view, end, at_ms) && (closed(view, end, at_ms) || closed(view, end, earlier))
        })
    }

    /// Whether two sessions state `port` as an end's own at `at_ms`, each
    /// live for that end then: an element granted it twice. A session whose
    /// offer nothing answered or refused, and that nothing ended, stays
    /// live.
    pub(crate) fn shared(&self, port: SocketAddr, at_ms: u64) -> bool {
        let mut holding = self.owners.get(&port).into_iter().flatten().filter(|s| {
            let Some(view) = self.views.get(s.session) else { return false };
            let Some(end) = view.ends().get(s.end) else { return false };
            self.live(view, end, at_ms) && end.own_at(port, at_ms)
        });
        let Some(first) = holding.next().map(|s| s.session) else { return false };
        holding.any(|s| s.session != first)
    }

    /// The ends that state `at` as their own, each with its session.
    fn ends_of(&self, at: SocketAddr) -> impl Iterator<Item = (&SessionView, &End)> + '_ {
        self.owners.get(&at).into_iter().flatten().filter_map(|s| {
            let view = self.views.get(s.session)?;
            Some((view, view.ends().get(s.end)?))
        })
    }

    /// The ends that state `at` as their own and hold at `at_ms` by an
    /// exchange their offerer follows, each with its session: on a port an
    /// element's duties follow the dialog attached then, never one whose
    /// answer stands aside or was displaced (ADR-0082 §5).
    fn followed_ends_of(
        &self,
        at: SocketAddr,
        at_ms: u64,
    ) -> impl Iterator<Item = (&SessionView, &End)> + '_ {
        self.ends_of(at).filter(move |(view, end)| view.followed(end, at_ms))
    }

    /// Whether the session `view` has not ended for `end` past the grace at
    /// `at_ms`.
    fn live(&self, view: &SessionView, end: &End, at_ms: u64) -> bool {
        view.ended_for(end).is_none_or(|e| at_ms <= e.saturating_add(self.grace_ms))
    }

    /// Rule 8: the end whose own address is the record's source and whose
    /// peer's address is its destination, one holding both in force at the
    /// send first, of a session live for it then before an ended one: a
    /// later call from the addresses an ended call stated is the later
    /// call's.
    fn sender(
        &self,
        record: &MediaRecord,
        findings: &mut Findings,
    ) -> Option<(Sender, &SessionView)> {
        for (at, side) in [(record.from, "from"), (record.to, "to")] {
            if !self.stated.contains(&at) {
                findings.note(Kind::AddressUnstated, record, || {
                    format!("{side} {at}, which no description states")
                });
            }
        }
        let owned = self.owners.get(&record.from)?;
        let view_of = |s: &Sender| Some((*s, self.views.get(s.session)?));
        let candidates: Vec<(Sender, &SessionView)> = owned
            .iter()
            .filter_map(view_of)
            .filter(|(s, v)| v.ends().get(s.end).is_some_and(|e| e.peer_states(record.to)))
            .collect();
        let at = record.at_ms;
        let held = |live_only: bool| {
            candidates.iter().find(|(s, v)| {
                v.ends().get(s.end).is_some_and(|e| {
                    e.own_at(record.from, at)
                        && e.peer_at(record.to, at)
                        && (!live_only || self.live(v, e, at))
                })
            })
        };
        let chosen = held(true).or_else(|| held(false)).or_else(|| candidates.first()).copied();
        if chosen.is_none() && self.stated.contains(&record.to) {
            let (from, to) = (record.from, record.to);
            findings.note(Kind::AddressUnpaired, record, || {
                format!("from {from} to {to}, which no session's two ends stated")
            });
        }
        chosen
    }

    /// Rule 10: sent once an exchange held for the sender and before the
    /// session ended for it, past the grace; whether the record is within.
    fn lifetime(
        &self,
        record: &MediaRecord,
        view: &SessionView,
        end: &End,
        findings: &mut Findings,
    ) -> bool {
        let at = record.at_ms;
        if !end.holds_at(at) {
            let fact = match end.first_ms() {
                Some(first) => {
                    format!("sent at {at} ms, before the exchange that holds for its sender from {first} ms")
                }
                None => format!("sent at {at} ms, before any exchange held for its sender"),
            };
            findings.note(Kind::BeforeDescription, record, || fact);
            return false;
        }
        let Some(ended) = view.ended_for(end).filter(|e| at > e.saturating_add(self.grace_ms))
        else {
            return true;
        };
        let after = at.saturating_sub(ended);
        let what = if view.left_for(end) == Some(ended) { "its dialog" } else { "the session" };
        findings.note(Kind::AfterEnd, record, || format!("sent {after} ms after {what} ended"));
        false
    }

    /// Rule 8 at the send: both addresses in force for the sender, an old
    /// one within the grace after the exchange that replaced it; whether
    /// they are.
    fn address(&self, record: &MediaRecord, end: &End, findings: &mut Findings) -> bool {
        let at = record.at_ms;
        let unheld = if !end.own_at(record.from, at) {
            Some(("from", record.from, end.own_retired(record.from, at)))
        } else if !end.peer_at(record.to, at) {
            Some(("to", record.to, end.peer_retired(record.to, at)))
        } else {
            None
        };
        let Some((side, address, retired)) = unheld else { return true };
        findings.note(Kind::AddressNotInForce, record, || match retired {
            Some(since) => format!("{side} {address}, out of force since {since} ms"),
            None => format!("{side} {address}, which no accepted exchange put in force"),
        });
        false
    }

    /// Rule 9: the sender's exchange in force sends from it and receives at
    /// its peer, or, the sender its offerer, an answer to that offer it does
    /// not follow lets it send to the record's destination
    /// ([`SessionView::aside_lets`]), at the send or the grace before it,
    /// the grace never under the millisecond a trace's instants are rounded
    /// to: a packet in the millisecond of the answer that closes its
    /// direction may precede it, as one in the BYE's millisecond precedes
    /// the end, when an exchange that opened the direction was in force within
    /// the grace before; whether it does.
    fn direction(
        &self,
        record: &MediaRecord,
        view: &SessionView,
        end: &End,
        findings: &mut Findings,
    ) -> bool {
        let closed = |at: u64| -> Option<Option<String>> {
            let (own, peer) = view.in_force(end, at)?;
            let why = if !own.direction.sends() {
                Some(format!("its source's description is {}", own.direction.token()))
            } else if peer.rtp.is_none() {
                Some("its taker's description states no address".to_string())
            } else {
                (!peer.direction.receives())
                    .then(|| format!("its taker's description is {}", peer.direction.token()))
            };
            Some(why.filter(|_| !view.aside_lets(end, at, record.to)))
        };
        let earlier = record.at_ms.saturating_sub(self.grace_ms.max(ROUNDED_MS));
        let opened_before =
            end.turns(earlier, record.at_ms).any(|at| matches!(closed(at), Some(None)));
        let Some(Some(why)) = closed(record.at_ms).filter(|_| !opened_before) else { return true };
        let (from, to) = (record.from, record.to);
        findings.note(Kind::DirectionClosed, record, || format!("{from} to {to}: {why}"));
        false
    }

    /// Rule 5: a payload type the receiver's description in force lists,
    /// at the send or within the grace before it (RFC 3264 §8.3.2).
    fn payload_type(
        &self,
        record: &MediaRecord,
        rtp: &RtpFields,
        view: &SessionView,
        end: &End,
        findings: &mut Findings,
    ) {
        let lists = |at: u64| {
            view.in_force(end, at).is_none_or(|(_, peer): (&Description, &Description)| {
                peer.payload_types.is_empty() || peer.payload_types.contains(&rtp.payload_type)
            })
        };
        let earlier = record.at_ms.saturating_sub(self.grace_ms);
        if end.turns(earlier, record.at_ms).any(lists) {
            return;
        }
        let pt = rtp.payload_type.get();
        findings.note(Kind::PayloadTypeOutside, record, || {
            format!("payload type {pt}, which its taker's description does not list")
        });
    }
}

/// The later of two instants media is judged from, `None` the latest.
fn later(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.zip(b).map(|(a, b)| a.max(b))
}
