//! The live transactions of one call, as the owner's `txn_index` files them.

use std::collections::HashSet;

use super::client_key::ClientSet;
use super::key::ServerTxnKey;

/// The live transactions of one call, by role (`Owner::txn_index`).
/// `settled` holds its client transactions that gave the call their final and
/// are held: an INVITE Accepted after a 2xx (RFC 6026 §7.2), a non-INVITE
/// Completed (RFC 3261 §17.1.2.2). Their obligation to the call is met, so they
/// are off its books, yet the call's release still reaches them.
#[derive(Default)]
pub(super) struct CallTxns {
    pub(super) client: ClientSet,
    pub(super) server: HashSet<ServerTxnKey>,
    pub(super) settled: ClientSet,
}

impl CallTxns {
    /// How many transactions are on the call's books: settled client ones
    /// aside.
    pub(super) fn on_books(&self) -> usize {
        self.client.len() + self.server.len()
    }

    /// No transaction of the call is resident, settled ones included.
    pub(super) fn holds_none(&self) -> bool {
        self.client.is_empty() && self.server.is_empty() && self.settled.is_empty()
    }

    /// Every client transaction of the call, settled ones included.
    pub(super) fn every_client(&self) -> impl Iterator<Item = &str> {
        self.client.iter().chain(self.settled.iter())
    }
}
