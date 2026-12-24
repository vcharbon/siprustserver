//! The connections of one endpoint, by their number, by their address and by
//! their authenticated peer.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::outbox::Outbox;
use super::secure::{PeerKey, PeerName};
use crate::poison;
use crate::types::ConnectionId;

/// One connection, open or being opened.
#[derive(Debug)]
pub(super) struct Connection {
    pub id: ConnectionId,
    pub peer: SocketAddr,
    /// The authenticated peer this side opens it for.
    pub meant_for: Option<PeerName>,
    pub outbox: Outbox,
}

impl Connection {
    /// Whether it takes messages for `who`: for anyone where `None`.
    fn serves(&self, who: Option<PeerKey>) -> bool {
        !self.outbox.is_ending() && (who.is_none() || self.id.peer() == who)
    }
}

/// Connections under what they are sought by, the most recent last. What has
/// none has no entry.
type Listed<K> = HashMap<K, Vec<Arc<Connection>>>;

fn unlist<K: Hash + Eq>(listed: &mut Listed<K>, under: &K, id: ConnectionId) {
    if let Some(connections) = listed.get_mut(under) {
        connections.retain(|c| c.id != id);
        if connections.is_empty() {
            listed.remove(under);
        }
    }
}

/// The most recent of `connections` that serves `who`. None is opened where one
/// is, so one being opened is never preferred to an open one.
fn newest(connections: &[Arc<Connection>], who: Option<PeerKey>) -> Option<&Arc<Connection>> {
    connections.iter().rev().find(|c| c.serves(who))
}

#[derive(Debug, Default)]
struct Held {
    by_id: HashMap<ConnectionId, Arc<Connection>>,
    by_address: Listed<SocketAddr>,
    by_peer: Listed<PeerKey>,
    released: bool,
}

impl Held {
    fn newest(&self, at: SocketAddr, who: Option<PeerKey>) -> Option<&Arc<Connection>> {
        newest(self.by_address.get(&at)?, who)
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

    fn open(
        &self,
        held: &mut Held,
        peer: SocketAddr,
        (who, meant_for): (Option<PeerKey>, Option<PeerName>),
    ) -> Arc<Connection> {
        let id = ConnectionId::of_peer(self.next_id.fetch_add(1, Ordering::Relaxed), who);
        let outbox = Outbox::new(self.max_unwritten);
        let connection = Arc::new(Connection { id, peer, meant_for, outbox });
        held.by_id.insert(id, connection.clone());
        held.by_address.entry(peer).or_default().push(connection.clone());
        if let Some(who) = who {
            held.by_peer.entry(who).or_default().push(connection.clone());
        }
        connection
    }

    /// A new connection from the address `peer`, of `who` where its peer is
    /// authenticated; `None` once the endpoint is released.
    pub fn add(&self, peer: SocketAddr, who: Option<PeerKey>) -> Option<Arc<Connection>> {
        let mut held = poison::table(&self.held);
        (!held.released).then(|| self.open(&mut held, peer, (who, None)))
    }

    /// The most recent connection with the address `peer`, of `who` where one
    /// is stated, that still takes messages, or a new one its caller opens
    /// (`true`). One lock spans both, so two sends never open two.
    pub fn newest_or_new(
        &self,
        peer: SocketAddr,
        whom: Option<(PeerKey, PeerName)>,
    ) -> (Arc<Connection>, bool) {
        let (who, meant_for) = whom.unzip();
        let mut held = poison::table(&self.held);
        match held.newest(peer, who) {
            Some(connection) => (connection.clone(), false),
            None => (self.open(&mut held, peer, (who, meant_for)), true),
        }
    }

    /// The most recent open connection of `who` whose address `is_there`.
    pub fn open_of(
        &self,
        who: PeerKey,
        is_there: impl Fn(SocketAddr) -> bool,
    ) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        let open = |c: &&Arc<Connection>| c.serves(None) && c.outbox.is_open() && is_there(c.peer);
        held.by_peer.get(&who)?.iter().rev().find(open).cloned()
    }

    /// The connection `id`, while it takes messages.
    pub fn get(&self, id: ConnectionId) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        held.by_id.get(&id).filter(|c| c.serves(None)).cloned()
    }

    pub fn remove(&self, connection: &Connection) {
        let mut held = poison::table(&self.held);
        held.by_id.remove(&connection.id);
        unlist(&mut held.by_address, &connection.peer, connection.id);
        if let Some(who) = connection.id.peer() {
            unlist(&mut held.by_peer, &who, connection.id);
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
