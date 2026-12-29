//! Where a seed's transaction lives and whom it is with.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::header::Via;
use sip_net::stream::TrustZone;
use sip_net::PeerAt;

use super::super::home::{HomeId, Homes};
use super::super::next_hop::NextHop;
use super::super::reliable::{Back, Toward};
use super::super::txn::Transaction;
use crate::seed::SeededBye;

/// The home a seed names, among those served, its peer and its BYE
/// ([`HomedSeed`](crate::HomedSeed)).
pub(in crate::layer) struct Place<'a> {
    pub(super) homes: &'a Homes,
    pub(super) home: HomeId,
    pub(super) peer: Option<PeerAt>,
    pub(super) zone: Option<TrustZone>,
    pub(super) bye: SeededBye,
}

impl Place<'_> {
    /// Where a client seed sends what it sends to `address`.
    pub(super) fn hop(&self, address: SocketAddr) -> NextHop {
        NextHop { address, peer: self.peer.clone(), zone: self.zone.clone() }
    }

    /// The way back of a server seed whose request's top Via is `via`: to its peer by
    /// name, no connection being known here.
    pub(super) fn back(&self, via: &Via) -> Option<Arc<Back>> {
        self.peer.clone().and_then(|peer| Back::to_peer(peer, via)).map(Arc::new)
    }

    /// Makes `txn`, a server seed whose request's top Via is `via`, that of the seed's peer.
    pub(super) fn is_with(&self, txn: &mut Transaction, via: &Via) {
        txn.back = self.back(via);
        txn.zone.clone_from(&self.zone);
    }

    /// Where a server seed's answers go: to `address`, [`back`](Self::back) to its peer.
    pub(super) fn toward(&self, via: &Via, address: SocketAddr) -> Toward {
        Toward::Answer { address, back: self.back(via), zone: self.zone.clone() }
    }

    /// Whether `occupant`, which holds a seed's identity, may take the seed's final: it
    /// lives on the seed's home and is with the seed's peer.
    pub(super) fn is_of(&self, occupant: &Transaction) -> bool {
        occupant.home == self.home
            && occupant.with_peer() == self.peer.as_ref().map(|peer| &peer.name)
            && occupant.zone == self.zone
    }
}
