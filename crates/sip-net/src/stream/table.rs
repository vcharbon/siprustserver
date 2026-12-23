//! The connections of one endpoint, by their number and by their peer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::outbox::Outbox;
use crate::poison;
use crate::types::ConnectionId;

/// One connection, open or being opened.
#[derive(Debug)]
pub(super) struct Connection {
    pub id: ConnectionId,
    pub peer: SocketAddr,
    pub outbox: Outbox,
}

#[derive(Debug, Default)]
struct Held {
    by_id: HashMap<ConnectionId, Arc<Connection>>,
    /// Each peer's connections, the most recent last. A peer with none has no
    /// entry.
    by_peer: HashMap<SocketAddr, Vec<Arc<Connection>>>,
    released: bool,
}

impl Held {
    fn newest(&self, peer: SocketAddr) -> Option<&Arc<Connection>> {
        self.by_peer.get(&peer)?.iter().rev().find(|c| !c.outbox.is_ending())
    }
}

/// The connections a send finds, and what numbers them.
#[derive(Debug)]
pub(super) struct Table {
    held: Mutex<Held>,
    next_id: AtomicU64,
    max_unwritten: usize,
}

impl Table {
    pub fn new(max_unwritten: usize) -> Self {
        Self { held: Mutex::default(), next_id: AtomicU64::new(1), max_unwritten }
    }

    fn open(&self, held: &mut Held, peer: SocketAddr) -> Arc<Connection> {
        let id = ConnectionId::new(self.next_id.fetch_add(1, Ordering::Relaxed));
        let connection = Arc::new(Connection { id, peer, outbox: Outbox::new(self.max_unwritten) });
        held.by_id.insert(id, connection.clone());
        held.by_peer.entry(peer).or_default().push(connection.clone());
        connection
    }

    /// A new connection of `peer`; `None` once the endpoint is released.
    pub fn add(&self, peer: SocketAddr) -> Option<Arc<Connection>> {
        let mut held = poison::table(&self.held);
        (!held.released).then(|| self.open(&mut held, peer))
    }

    /// The most recent connection of `peer` that still takes messages, or a new
    /// one its caller opens (`true`). One lock spans both, so two sends never
    /// open two.
    pub fn newest_or_new(&self, peer: SocketAddr) -> (Arc<Connection>, bool) {
        let mut held = poison::table(&self.held);
        match held.newest(peer) {
            Some(connection) => (connection.clone(), false),
            None => (self.open(&mut held, peer), true),
        }
    }

    /// The most recent connection of `peer` that still takes messages.
    pub fn newest(&self, peer: SocketAddr) -> Option<Arc<Connection>> {
        poison::table(&self.held).newest(peer).cloned()
    }

    /// The connection `id`, while it takes messages.
    pub fn get(&self, id: ConnectionId) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        held.by_id.get(&id).filter(|c| !c.outbox.is_ending()).cloned()
    }

    pub fn remove(&self, connection: &Connection) {
        let mut held = poison::table(&self.held);
        held.by_id.remove(&connection.id);
        if let Some(of_peer) = held.by_peer.get_mut(&connection.peer) {
            of_peer.retain(|c| c.id != connection.id);
            if of_peer.is_empty() {
                held.by_peer.remove(&connection.peer);
            }
        }
    }

    /// Accept no connection any more, and end each one once it is drained.
    pub fn release(&self) {
        let mut held = poison::table(&self.held);
        held.released = true;
        held.by_id.values().for_each(|c| c.outbox.finish());
    }

    pub fn is_released(&self) -> bool {
        poison::table(&self.held).released
    }
}
