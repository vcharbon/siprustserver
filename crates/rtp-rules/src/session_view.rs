//! One session as each of its ends knows it over time (RFC 3264 §4 to §8):
//! an answered exchange holds for the answerer from its answer's send and,
//! but for the answer of a dialog the offerer does not follow, for the
//! offerer from the answer's delivery; a refused or unanswered one changes
//! nothing. An address is in force for an end over windows: those
//! of each exchange that held for it, until the next one held, or the last
//! one's dialog end where it is an answer the offerer does not follow, plus
//! the grace, and those its offers state while they wait for their outcome
//! (§8.3.1: the offerer listens on a new address from its offer's send).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::signalling::{Description, Exchange, Outcome, Session};

/// The instant past every trace's.
const NEVER: u64 = u64::MAX;

/// An address in force for an end from one instant to another, both
/// included; `accepted` when an exchange that held put it in force.
#[derive(Debug, Clone, Copy)]
struct Window {
    at: SocketAddr,
    from_ms: u64,
    until_ms: u64,
    accepted: bool,
}

/// An exchange holding for an end from an instant: its index, and whether
/// the end is its offerer.
#[derive(Debug, Clone, Copy)]
struct Epoch {
    from_ms: u64,
    exchange: usize,
    offerer: bool,
}

/// One end of a session: its name, the exchanges that held for it, and the
/// windows of the addresses it sends from and to.
#[derive(Debug, Clone)]
pub(crate) struct End {
    name: String,
    epochs: Vec<Epoch>,
    own: Vec<Window>,
    peer: Vec<Window>,
}

impl End {
    fn new(name: &str) -> Self {
        Self { name: name.to_string(), epochs: Vec::new(), own: Vec::new(), peer: Vec::new() }
    }

    /// Every address it states as its own.
    pub(crate) fn own_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.own.iter().map(|w| w.at)
    }

    /// Whether its peer states `at` at any instant.
    pub(crate) fn peer_states(&self, at: SocketAddr) -> bool {
        self.peer.iter().any(|w| w.at == at)
    }

    /// Whether it may send from `at` at `at_ms`.
    pub(crate) fn own_at(&self, at: SocketAddr, at_ms: u64) -> bool {
        within(&self.own, at, at_ms)
    }

    /// Whether it may send to `at` at `at_ms`.
    pub(crate) fn peer_at(&self, at: SocketAddr, at_ms: u64) -> bool {
        within(&self.peer, at, at_ms)
    }

    /// When an exchange that held last took `at` out of force as its own
    /// before `at_ms`.
    pub(crate) fn own_retired(&self, at: SocketAddr, at_ms: u64) -> Option<u64> {
        retired(&self.own, at, at_ms)
    }

    /// When an exchange that held last took `at` out of force as its peer's
    /// before `at_ms`.
    pub(crate) fn peer_retired(&self, at: SocketAddr, at_ms: u64) -> Option<u64> {
        retired(&self.peer, at, at_ms)
    }

    /// The exchange that holds for it at `at_ms`.
    fn epoch_index_at(&self, at_ms: u64) -> Option<Epoch> {
        let held = self.epochs.partition_point(|e| e.from_ms <= at_ms);
        self.epochs.get(held.checked_sub(1)?).copied()
    }

    /// `from_ms`, then each instant up to `at_ms` another exchange held for it
    /// from: between them they see every exchange that held in that time.
    pub(crate) fn turns(&self, from_ms: u64, at_ms: u64) -> impl Iterator<Item = u64> + '_ {
        let within = move |ms: &u64| from_ms < *ms && *ms <= at_ms;
        let held = self.epochs.iter().map(|e| e.from_ms).filter(within);
        std::iter::once(from_ms).chain(held)
    }

    /// Whether an exchange holds for it at `at_ms`.
    pub(crate) fn holds_at(&self, at_ms: u64) -> bool {
        self.epoch_index_at(at_ms).is_some()
    }

    /// When the first exchange held for it.
    pub(crate) fn first_ms(&self) -> Option<u64> {
        self.epochs.first().map(|e| e.from_ms)
    }
}

fn within(windows: &[Window], at: SocketAddr, at_ms: u64) -> bool {
    windows.iter().any(|w| w.at == at && w.from_ms <= at_ms && at_ms <= w.until_ms)
}

fn retired(windows: &[Window], at: SocketAddr, at_ms: u64) -> Option<u64> {
    windows
        .iter()
        .filter(|w| w.at == at && w.accepted && w.until_ms < at_ms)
        .map(|w| w.until_ms)
        .max()
}

/// A session as its ends know it.
#[derive(Debug, Clone)]
pub(crate) struct SessionView {
    session: Session,
    ends: Vec<End>,
}

impl SessionView {
    pub(crate) fn new(session: &Session, grace_ms: u64) -> Self {
        let mut ends: Vec<End> = Vec::new();
        for d in session.descriptions() {
            if !ends.iter().any(|e| e.name == d.party) {
                ends.push(End::new(&d.party));
            }
        }
        for (index, exchange) in session.exchanges.iter().enumerate() {
            hold(&mut ends, index, exchange, grace_ms);
        }
        for end in &mut ends {
            end.epochs.sort_by_key(|e| e.from_ms);
            let held: Vec<(Epoch, u64)> = end
                .epochs
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    let next = end.epochs.get(i.saturating_add(1)).map(|n| n.from_ms);
                    let until = next.or_else(|| dialog_left(session, &end.name, *e));
                    (*e, until.map_or(NEVER, |n| n.saturating_add(grace_ms)))
                })
                .collect();
            for (epoch, until_ms) in held {
                let Some((own, peer)) = pair_of(session, epoch) else { continue };
                let window = |at| Window { at, from_ms: epoch.from_ms, until_ms, accepted: true };
                end.own.extend(addresses(own).into_iter().map(window));
                end.peer.extend(addresses(peer).into_iter().map(window));
            }
        }
        Self { session: session.clone(), ends }
    }

    pub(crate) fn ends(&self) -> &[End] {
        &self.ends
    }

    /// Whether every exchange opened by `at_ms` was known answered or
    /// refused by both its ends, `grace_ms` before it: none is under way.
    /// Early dialogs attached in turn closer together than that never
    /// settle, and nothing is owed between them.
    pub(crate) fn settled_at(&self, at_ms: u64, grace_ms: u64) -> bool {
        let opened = |x: &&Exchange| x.under_way_from_ms().is_some_and(|from| from <= at_ms);
        self.session.exchanges.iter().filter(opened).all(|x| {
            let known = match &x.outcome {
                Outcome::Answered(answer) => answer.known_ms(),
                Outcome::Refused(at) => at.known_ms(),
                Outcome::Pending => return false,
            };
            known.saturating_add(grace_ms) < at_ms
        })
    }

    /// When the session ended for `end`, if it did: at the session's end,
    /// or earlier where `end` left it ([`SessionView::left_for`]).
    pub(crate) fn ended_for(&self, end: &End) -> Option<u64> {
        let ended = self.session.ended.as_ref().map(|e| e.for_party(&end.name));
        match (ended, self.left_for(end)) {
            (Some(ended), Some(left)) => Some(ended.min(left)),
            (ended, left) => ended.or(left),
        }
    }

    /// When `end` left the session before it ended: the last exchange that
    /// held for it is an answer the offerer does not follow, whose dialog
    /// ended ([`Exchange::dialog_ended`]).
    pub(crate) fn left_for(&self, end: &End) -> Option<u64> {
        let last = self.session.exchanges.get(end.epochs.last()?.exchange)?;
        let ended = last.dialog_ended.as_ref().filter(|_| !last.holds_offerer())?;
        Some(ended.for_party(&end.name))
    }

    /// The descriptions in force for `end` at `at_ms`: its own and its
    /// peer's.
    pub(crate) fn in_force(&self, end: &End, at_ms: u64) -> Option<(&Description, &Description)> {
        pair_of(&self.session, end.epoch_index_at(at_ms)?)
    }

    /// Whether `end`, the offerer of the exchange in force for it at
    /// `at_ms`, may send to `to` then under an answer to that offer it does
    /// not follow: the latest answer of some answerer it knew by then is
    /// given aside and lets it ([`lets_aside`]). In SIP, before the 2xx the
    /// caller of a forked INVITE cannot tell which early dialog is attached,
    /// so any live one lets her send.
    pub(crate) fn aside_lets(&self, end: &End, at_ms: u64, to: SocketAddr) -> bool {
        let Some(epoch) = end.epoch_index_at(at_ms).filter(|e| e.offerer) else { return false };
        let Some(offer) = self.session.exchanges.get(epoch.exchange).map(|x| &x.offer) else {
            return false;
        };
        let mut latest: BTreeMap<&str, &Exchange> = BTreeMap::new();
        for x in self.session.exchanges.iter().filter(|x| x.offer == *offer) {
            if let Some(answer) = x.answer().filter(|a| a.known_ms() <= at_ms) {
                latest.insert(answer.party.as_str(), x);
            }
        }
        latest.values().any(|x| lets_aside(x, &end.name, to, at_ms))
    }

    /// Whether the exchange that holds for `end` at `at_ms` is one its
    /// offerer follows: not an answer given aside, as a dialog's answer is
    /// from the instant another displaces it ([`Exchange::holds_offerer`]).
    pub(crate) fn followed(&self, end: &End, at_ms: u64) -> bool {
        let Some(epoch) = end.epoch_index_at(at_ms) else { return false };
        self.session.exchanges.get(epoch.exchange).is_some_and(Exchange::holds_offerer)
    }
}

/// Whether `x`, an answer the offerer `offerer` does not follow, lets her
/// send to `to` at `at_ms`: its dialog not ended and its offer not finally
/// answered for her then ([`Exchange::dialog_ended`],
/// [`Exchange::offer_answered`]), her offer sending, the answer receiving
/// at `to`.
fn lets_aside(x: &Exchange, offerer: &str, to: SocketAddr, at_ms: u64) -> bool {
    let Some(answer) = x.answer().filter(|_| !x.holds_offerer()) else { return false };
    let live = x.dialog_ended.as_ref().is_none_or(|e| at_ms < e.for_party(offerer));
    let early = x.offer_answered.is_none_or(|a| at_ms < a.known_ms());
    let open = x.offer.direction.sends() && answer.direction.receives();
    live && early && open && answer.rtp == Some(to)
}

/// `exchange`, the `index`th of its session, in its ends' views: each
/// address its offer states while it waits for its outcome, and, answered,
/// the exchange holding for each end it holds from the instant that end
/// knew the answer.
fn hold(ends: &mut [End], index: usize, exchange: &Exchange, grace_ms: u64) {
    let offer = &exchange.offer;
    let Some(offerer) = ends.iter().position(|e| e.name == offer.party) else { return };
    let answerer = match &exchange.outcome {
        Outcome::Answered(answer) => ends.iter().position(|e| e.name == answer.party),
        Outcome::Refused(_) | Outcome::Pending => ends.iter().position(|e| e.name != offer.party),
    };
    let Some(answerer) = answerer.filter(|a| *a != offerer) else { return };
    let (offerer_closes, answerer_closes) = match &exchange.outcome {
        Outcome::Answered(answer) => {
            let held = |offerer, from_ms| Epoch { from_ms, exchange: index, offerer };
            if let Some(e) = ends.get_mut(offerer).filter(|_| exchange.holds_offerer()) {
                e.epochs.push(held(true, answer.known_ms()));
            }
            if let Some(e) = ends.get_mut(answerer) {
                e.epochs.push(held(false, answer.sent_ms));
            }
            (answer.known_ms(), answer.sent_ms)
        }
        Outcome::Refused(at) => {
            (at.known_ms().saturating_add(grace_ms), at.sent_ms.saturating_add(grace_ms))
        }
        Outcome::Pending => (NEVER, NEVER),
    };
    let waiting = |from_ms, until_ms| {
        addresses(offer).into_iter().map(move |at| Window {
            at,
            from_ms,
            until_ms,
            accepted: false,
        })
    };
    if let Some(e) = ends.get_mut(offerer) {
        e.own.extend(waiting(offer.sent_ms, offerer_closes));
    }
    if let Some(e) = ends.get_mut(answerer) {
        e.peer.extend(waiting(offer.known_ms(), answerer_closes));
    }
}

/// When `party`, an end `epoch` holds for, knew its dialog ended, where
/// `epoch`'s exchange is an answer the offerer does not follow whose dialog
/// ended ([`Exchange::dialog_ended`]).
fn dialog_left(session: &Session, party: &str, epoch: Epoch) -> Option<u64> {
    let exchange = session.exchanges.get(epoch.exchange)?;
    let ended = exchange.dialog_ended.as_ref().filter(|_| !exchange.holds_offerer())?;
    Some(ended.for_party(party))
}

/// The addresses `d` states.
fn addresses(d: &Description) -> Vec<SocketAddr> {
    [d.rtp, d.rtcp].into_iter().flatten().collect()
}

/// The descriptions `epoch` holds for its end: its own and its peer's.
fn pair_of(session: &Session, epoch: Epoch) -> Option<(&Description, &Description)> {
    let exchange = session.exchanges.get(epoch.exchange)?;
    let answer = exchange.answer()?;
    Some(if epoch.offerer { (&exchange.offer, answer) } else { (answer, &exchange.offer) })
}
