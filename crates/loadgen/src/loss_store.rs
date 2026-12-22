//! A load call's loss-fact store: one per call, sampled or not, fed once by
//! the call's mux endpoints ([`CopyTap`]), the provider of the call's loss
//! facts (ADR-0071 §4). It keeps, per message any copy of which the loss
//! model lost or held, every copy the endpoints sent or took ([`copies`]),
//! held copies apart from lost ones; the departures that say whether a
//! request reached the SUT ahead of its UA's own final ([`departures`]); and
//! the responses each endpoint took, in arrival order.
//!
//! It states the call's [`LossFacts`], the lost datagrams the actors read
//! ([`LossNotes`] read from it, [`notes`]) and the departure fact the dialog
//! judges read ([`AheadOfFinal`]), and tells the outcome record's facts each
//! lost copy as it is lost. Every copy it is told takes the next place in its
//! order, kept or not, so a judge names a message no loss touched by the
//! place it took ([`LossStore::place`]). Its size follows the call's dialogs,
//! losses and holds: a datagram no loss touches leaves nothing once its
//! transaction's lifetime is over.

mod copies;
mod departures;
mod notes;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rfc_rules::loss::{Fate, Ident, LossFacts, Side as Record};
use rfc_rules::Kind;
use scenario_harness::dialogs::{AheadOfFinal, DialogEnd, LaneLosses};
use scenario_harness::held::{in_arc, HeldBytes};
use scenario_harness::realcall::{LossNotes, LossSink, LossSource, LostMessage};
use sip_message::SipRequest;

use crate::mux::{CopyTap, Datagram, Dir, Lane};
use crate::outcome::CallWire;
use copies::{Copies, Told};
use departures::Departures;

/// The heap bytes a store holds, by part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StoreBytes {
    /// The store itself, the copies kept, the lanes and their arrivals.
    pub(crate) facts: usize,
    /// The departures kept, and the early dialogs open.
    pub(crate) departures: usize,
}

/// One call's loss-fact store; see the module.
///
/// Lock order: a dialog judge's own lock, then `inner`, then `departures`.
/// A judge reads the loss facts under `inner` and the departure fact under
/// `departures`, each while it judges; the actors' sink runs under `inner`
/// and touches no judge, and the outcome facts are told a lost copy with
/// both released.
pub(crate) struct LossStore {
    /// The place the next copy takes in the store's order, taken under
    /// `inner`.
    next: AtomicU64,
    /// The call's loss model loses or holds copies.
    lossy: bool,
    inner: Mutex<Inner>,
    departures: Mutex<Departures>,
    /// The facts the call's outcome record states, told each lost copy.
    wire: Option<CallWire>,
}

struct Inner {
    lanes: Vec<LaneState>,
    copies: Copies,
    /// What the call's actors are handed each lost datagram as it is noted.
    sink: Option<LossSink>,
}

impl Inner {
    fn new(lossy: bool) -> Self {
        Inner { lanes: Vec::new(), copies: Copies::new(lossy), sink: None }
    }
}

/// One endpoint of the call, and the responses it took, each distinct
/// `(status, CSeq method)` once, in arrival order.
struct LaneState {
    lane: Lane,
    arrived: Vec<(u16, String)>,
}

impl LossStore {
    /// The store of a call whose loss model loses or holds copies when
    /// `lossy`, telling `wire` each lost copy; `wire` reads its losses from
    /// it ([`CallWire::read_losses_from`]).
    pub(crate) fn new(lossy: bool, wire: Option<CallWire>) -> Arc<Self> {
        let (inner, departures) = (Mutex::new(Inner::new(lossy)), Mutex::default());
        let next = AtomicU64::new(0);
        let store = Arc::new(LossStore { next, lossy, inner, departures, wire });
        if let Some(wire) = &store.wire {
            wire.read_losses_from(Arc::downgrade(&store));
        }
        store
    }

    /// The place the next copy told takes in the store's order. A mux
    /// endpoint tells its wire tap of a datagram before its copy tap, so the
    /// wire tap reads here the place that datagram's copy takes; a copy
    /// another task tells in between takes it first (ADR-0071 §4).
    pub(crate) fn place(&self) -> u64 {
        self.next.load(Ordering::Relaxed)
    }

    /// Whether the call's loss model loses or holds copies.
    pub(crate) fn lossy(&self) -> bool {
        self.lossy
    }

    /// The call's loss facts as they stand: every copy kept, its place the
    /// store's order of the copies its endpoints sent and took.
    pub(crate) fn loss_facts(&self) -> LossFacts {
        self.inner.lock().unwrap().copies.loss_facts()
    }

    /// The lost datagrams the call's actors read, kept by this store.
    pub(crate) fn notes(self: &Arc<Self>) -> LossNotes {
        LossNotes::read_from(self.clone())
    }

    /// Whether a request a UA sent reached the SUT ahead of the UA's own
    /// final, as the departures kept show it.
    pub(crate) fn ahead_of_final(self: &Arc<Self>) -> AheadOfFinal {
        let store = self.clone();
        AheadOfFinal::new(move |answer, end| store.departures.lock().unwrap().ahead(answer, end))
    }

    /// The heap bytes the store holds, an estimate by capacity
    /// ([`scenario_harness::held`]).
    pub(crate) fn held_bytes(&self) -> StoreBytes {
        let g = self.inner.lock().unwrap();
        let Inner { lanes, copies, sink: _ } = &*g;
        let facts = in_arc::<LossStore>(lanes.held_bytes() + copies.held_bytes());
        StoreBytes { facts, departures: self.departures.lock().unwrap().held_bytes() }
    }

    /// Drop everything the store keeps: the call's last reader is done.
    pub(crate) fn free(&self) {
        let mut g = self.inner.lock().unwrap();
        *g = Inner::new(g.copies.lossy());
        *self.departures.lock().unwrap() = Departures::default();
    }

    /// Keep one copy, tell the actors of it when they read it as lost, and
    /// the outcome facts when it was lost or held; returns the place it took.
    fn told(
        &self,
        lane: &Lane,
        d: &Datagram<'_>,
        (record, peer, fate): (Record, SocketAddr, Fate),
    ) -> u64 {
        let mut g = self.inner.lock().unwrap();
        let Inner { lanes, copies, sink } = &mut *g;
        let at = self.next.fetch_add(1, Ordering::Relaxed);
        let l = lane_of(lanes, lane);
        let arrived = &lanes[l].arrived;
        let told =
            Told { record, lane: l, lane_key: &lane.key, peer, fate, at, arrived: arrived.len() };
        let kept = copies.copy(&told, d);
        if let (Some(t), Some(sink)) = (kept, sink.as_ref()) {
            let copy = t.copies.last().copied();
            if let Some(c) = copy.filter(|c| notes::noted(t, c)) {
                sink(&notes::note(t, &c, lane.leg.as_deref(), arrived));
            }
        }
        if record == Record::Sender {
            let mut departures = self.departures.lock().unwrap();
            departures.sent(d);
            if fate == Fate::Delivered {
                departures.departed(d, copies.sent_touched(l, peer, d));
            }
        }
        drop(g);
        match fate {
            Fate::Lost => {
                let dir = if record == Record::Sender { Dir::Out } else { Dir::In };
                self.wire.iter().for_each(|w| w.lost(lane.side(), dir, d));
            }
            Fate::Held => self.wire.iter().for_each(CallWire::held),
            Fate::Delivered => {}
        }
        at
    }
}

/// A call's loss-fact store, as the copy tap its mux network is handed
/// ([`crate::mux::MuxNetwork::with_copy_tap`]): `lossy` when the call's loss
/// model loses or holds copies, telling `wire` each lost copy.
pub fn loss_fact_store(lossy: bool, wire: Option<CallWire>) -> Arc<dyn CopyTap> {
    LossStore::new(lossy, wire)
}

/// The identity the store gives the request the response `d` answers, as the
/// endpoint `lane` sent it to `peer`, who answered it: the response's own
/// identity, its ends the other way, its kind its CSeq method (RFC 3261
/// §8.2.6.2: a response copies its request's Call-ID, From, CSeq and Via).
pub(crate) fn answered_request(lane: &Lane, peer: SocketAddr, d: &Datagram<'_>) -> Option<Ident> {
    let ident = copies::ident((Record::Sender, &lane.key, peer), d)?;
    let method = d.id().cseq_method?.to_string();
    Some(Ident { kind: Kind::Request { method }, ..ident })
}

/// The index of `lane` among `lanes`, added when new.
fn lane_of(lanes: &mut Vec<LaneState>, lane: &Lane) -> usize {
    match lanes.iter().position(|l| l.lane == *lane) {
        Some(i) => i,
        None => {
            lanes.push(LaneState { lane: lane.clone(), arrived: Vec::new() });
            lanes.len() - 1
        }
    }
}

impl CopyTap for LossStore {
    fn sent(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) {
        self.told(lane, d, (Record::Sender, peer, fate));
    }

    fn received(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) -> Option<u64> {
        Some(self.told(lane, d, (Record::Taker, peer, fate)))
    }

    fn departed(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        let mut g = self.inner.lock().unwrap();
        let Inner { lanes, copies, .. } = &mut *g;
        let l = lane_of(lanes, lane);
        let touched = copies.sent_touched(l, peer, d);
        self.departures.lock().unwrap().departed(d, touched);
    }

    fn arrived(&self, lane: &Lane, d: &Datagram<'_>, _: SocketAddr) {
        let id = d.id();
        let (Some(status), Some(method)) = (id.status, id.cseq_method) else { return };
        let mut g = self.inner.lock().unwrap();
        let Inner { lanes, .. } = &mut *g;
        let l = lane_of(lanes, lane);
        let arrived = &mut lanes[l].arrived;
        if !arrived.iter().any(|(s, m)| *s == status && m == method) {
            arrived.push((status, method.to_string()));
        }
    }
}

/// The store as the provider the call's dialog tables ask while they judge
/// (ADR-0071 §4): they stamp the places they need as they go, a copy taken at
/// the place its arrival carried ([`CopyTap::received`]), since the store
/// keeps no copy no loss touched to search them in.
impl LaneLosses for LossStore {
    fn facts(&self) -> LossFacts {
        self.loss_facts()
    }

    /// `None` on a call whose loss model loses nothing: no loss explains a
    /// verdict there, so the tables stamp nothing.
    fn stamp(&self) -> Option<u64> {
        self.lossy.then(|| self.place())
    }

    fn end_known_at(&self, _: &SipRequest, _: DialogEnd) -> Option<u64> {
        None
    }

    fn higher_arrival(&self, _: SocketAddr, _: &SipRequest) -> Option<u64> {
        None
    }
}

impl LossSource for LossStore {
    fn lost(&self) -> Vec<LostMessage> {
        noted(&self.inner.lock().unwrap())
    }

    fn watch(&self, sink: LossSink) {
        let mut g = self.inner.lock().unwrap();
        noted(&g).iter().for_each(&sink);
        g.sink = Some(sink);
    }

    fn unwatch(&self) {
        self.inner.lock().unwrap().sink = None;
    }
}

/// Every copy the actors read as lost, in the store's order.
fn noted(g: &Inner) -> Vec<LostMessage> {
    let mut noted: Vec<(u64, LostMessage)> =
        g.copies
            .touched()
            .iter()
            .flat_map(|t| {
                let lane = &g.lanes[t.lane];
                t.copies.iter().filter(|c| notes::noted(t, c)).map(move |c| {
                    (c.at, notes::note(t, c, lane.lane.leg.as_deref(), &lane.arrived))
                })
            })
            .collect();
    noted.sort_by_key(|(at, _)| *at);
    noted.into_iter().map(|(_, m)| m).collect()
}

impl HeldBytes for LaneState {
    fn held_bytes(&self) -> usize {
        let LaneState { lane: Lane { leg, key, addr: _ }, arrived } = self;
        leg.held_bytes() + key.held_bytes() + arrived.held_bytes()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lane_losses_tests;

#[cfg(test)]
mod mux_tests;
