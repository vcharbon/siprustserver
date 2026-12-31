//! [`NextHop`]: where a request goes, and whom it is for where peers are
//! authenticated (RFC 3261 §26.3.2.2): an address may be another peer's by the
//! time the request leaves, a name may not.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::{Method, SipMessage, SipResponse};
use sip_net::stream::TrustZone;
use sip_net::PeerAt;

use super::home::{Arrival, HomeId, Homes};
use super::owner::Owner;
use super::txn::Transaction;
use crate::event::{SentFor, TransactionEvent};

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHop {
    pub address: SocketAddr,
    /// The authenticated peer it is for: it goes on a connection of that peer, one
    /// opened to `address` where the peer is expected there, or nowhere. `None`:
    /// whoever is at `address`, on a home whose peers are authenticated the one
    /// peer expected there.
    pub peer: Option<PeerAt>,
    /// The trust zone whose answers are its answers, where nobody authenticates the peer
    /// and the host tells zones apart. `None`: not known yet, that of its first answer.
    pub zone: Option<TrustZone>,
}

impl From<SocketAddr> for NextHop {
    fn from(address: SocketAddr) -> Self {
        Self { address, peer: None, zone: None }
    }
}

impl NextHop {
    /// This hop, its peer told by its address from `home` where it states none and
    /// one alone is expected there.
    pub(super) fn known_from(mut self, homes: &Homes, home: HomeId) -> Self {
        let told = || homes.get(home)?.endpoint().peer_at(self.address).map(PeerAt::from);
        self.peer = self.peer.take().or_else(told);
        self
    }
}

impl Transaction {
    /// Where a client transaction sends what it sends to `address`: to its peer,
    /// as its request went.
    pub(super) fn hop(&self, address: SocketAddr) -> NextHop {
        NextHop { address, peer: self.peer.clone(), zone: self.zone.clone() }
    }

    /// Where the CANCEL of a client transaction and the ACK of its refusal go (RFC 3261
    /// §9.1, §17.1.1.3): where its peer answered from, which may be another of its places
    /// than the request was sent to; to `address` where nobody is authenticated.
    pub(super) fn answered_hop(&self, address: SocketAddr) -> NextHop {
        self.hop(self.peer.as_ref().and_then(|peer| peer.last_at).unwrap_or(address))
    }
}

impl Owner {
    /// `hop`, for a CANCEL or the ACK of a 2xx, as `method` says, on the client
    /// transaction at `branch`: of that transaction's peer while one is held, the CANCEL
    /// where the INVITE [was answered from](Transaction::answered_hop), the ACK at the
    /// address its dialog states (RFC 3261 §13.2.2.4).
    pub(super) fn hop_of(&self, method: &Method, branch: Option<&str>, hop: &NextHop) -> NextHop {
        let held = branch.and_then(|branch| self.clients.get(branch));
        held.map_or_else(
            || hop.clone(),
            |txn| match method {
                Method::Cancel => txn.answered_hop(hop.address),
                _ => txn.hop(hop.address),
            },
        )
    }

    /// Whether `message` is a response from another authenticated peer than the
    /// one its client transaction's request went to, counted when it is: whoever
    /// learns a branch answers for nobody else. A transaction whose peer is not
    /// known takes none from a peer that is. So with one from another trust zone than the
    /// request's; one that names no zone is a front proxy's own word.
    pub(super) fn is_answer_of_another_peer(&self, message: &SipMessage) -> bool {
        let SipMessage::Response(resp) = message else { return false };
        let other = self.answers_for_another(resp);
        if other {
            let count = &self.metrics.responses_of_another_peer;
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.count_stray();
        }
        other
    }

    /// The response `resp`, received where `arrival` says from the sender of this
    /// turn, as it is handed up: whether it matched a client transaction, and
    /// [`Self::sent_for`].
    pub(super) fn response_event(
        &self,
        resp: SipResponse,
        arrival: Arrival,
        sent_for: (bool, Option<SentFor>),
    ) -> TransactionEvent {
        TransactionEvent::response(
            resp,
            arrival,
            (self.sender.clone(), self.zone.clone()),
            sent_for,
        )
    }

    /// The sender of this turn answers the client transaction at `branch`: what else
    /// that transaction sends goes first to where it wrote from, and from then on it is
    /// with the trust zone of that sender alone.
    pub(super) fn heard_from(&mut self, branch: &str) {
        if let (Some(zone), Some(txn)) = (&self.zone, self.clients.get_mut(branch)) {
            txn.zone.get_or_insert_with(|| zone.clone());
        }
        let Some(wrote_from) = self.sender.as_ref().map(|sender| sender.ends.peer) else { return };
        let peer = self.clients.get_mut(branch).and_then(|txn| txn.peer.as_mut());
        if let Some(peer) = peer {
            peer.last_at = Some(wrote_from);
        }
    }

    /// Who sent the message of this turn: the name of the peer, else of its trust zone.
    pub(super) fn sender_name(&self) -> Option<Arc<str>> {
        let zone = || self.zone.as_ref().map(TrustZone::shared);
        self.sender.as_ref().map(|sender| sender.name.shared()).or_else(zone)
    }

    /// The call the request of the client transaction at `branch` was sent for;
    /// `None` with no such transaction, and where neither its peer nor its zone is known.
    pub(super) fn sent_for(&self, branch: &str) -> Option<SentFor> {
        let asked = self.clients.get(branch);
        asked.filter(|txn| txn.peer.is_some() || txn.zone.is_some()).map(|txn| SentFor {
            call_ref: txn.call_ref.clone(),
            leg_id: txn.leg_id.clone(),
            incarnation_mark: txn.incarnation_mark.clone(),
        })
    }

    /// The front proxy's word that nobody was reached is of no peer, and is for whoever
    /// asked.
    fn answers_for_another(&self, resp: &SipResponse) -> bool {
        if self.is_told_unreached {
            return false;
        }
        let asked = self.clients.get(resp.top_via().branch().unwrap_or_default());
        let sender = self.sender.as_ref().map(|sender| &sender.name);
        let is_elsewhere = |txn: &Transaction| {
            txn.zone.as_ref().zip(self.zone.as_ref()).is_some_and(|(its, zone)| its != zone)
        };
        asked.is_some_and(|txn| {
            txn.peer.as_ref().map(|peer| &peer.name) != sender || is_elsewhere(txn)
        })
    }
}
