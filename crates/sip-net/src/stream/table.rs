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
    /// Where it was sought before its address, in vain.
    sought: Vec<SocketAddr>,
    pub outbox: Arc<Outbox>,
}

impl Connection {
    /// Whether it takes messages for `who`: for anyone where `None`.
    fn serves(&self, who: Option<PeerKey>) -> bool {
        !self.outbox.is_ending() && (who.is_none() || self.id.peer() == who)
    }

    /// Whether it is being opened, and was sought at `address` first.
    fn came_from(&self, address: SocketAddr) -> bool {
        self.sought.contains(&address) && !self.outbox.is_open() && self.serves(None)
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

    fn come_from(&self, at: SocketAddr, who: PeerKey) -> Option<&Arc<Connection>> {
        self.by_peer.get(&who)?.iter().find(|c| c.came_from(at))
    }

    fn list(&mut self, connection: &Arc<Connection>) {
        self.by_id.insert(connection.id, connection.clone());
        self.by_address.entry(connection.peer).or_default().push(connection.clone());
        if let Some(who) = connection.id.peer() {
            self.by_peer.entry(who).or_default().push(connection.clone());
        }
    }

    fn unlist(&mut self, connection: &Connection) {
        self.by_id.remove(&connection.id);
        unlist(&mut self.by_address, &connection.peer, connection.id);
        if let Some(who) = connection.id.peer() {
            unlist(&mut self.by_peer, &who, connection.id);
        }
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
        let outbox = Arc::new(Outbox::new(self.max_unwritten));
        let connection = Arc::new(Connection { id, peer, meant_for, sought: Vec::new(), outbox });
        held.list(&connection);
        connection
    }

    /// A new connection from the address `peer`, of `who` where its peer is
    /// authenticated; `None` once the endpoint is released.
    pub fn add(&self, peer: SocketAddr, who: Option<PeerKey>) -> Option<Arc<Connection>> {
        let mut held = poison::table(&self.held);
        (!held.released).then(|| self.open(&mut held, peer, (who, None)))
    }

    /// The most recent connection with the address `peer`, of `who` where one
    /// is stated, that still takes messages, or the one being opened for `who` that
    /// was sought there first, or a new one its caller opens (`true`). One lock spans
    /// them, so two sends never open two. `None` once the endpoint is released.
    pub fn newest_or_new(
        &self,
        peer: SocketAddr,
        whom: Option<(PeerKey, PeerName)>,
    ) -> Option<(Arc<Connection>, bool)> {
        let (who, meant_for) = whom.unzip();
        let mut held = poison::table(&self.held);
        let there = held.newest(peer, who);
        if let Some(connection) = there.or_else(|| held.come_from(peer, who?)) {
            return Some((connection.clone(), false));
        }
        (!held.released).then(|| (self.open(&mut held, peer, (who, meant_for)), true))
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

    /// The open connection of `who` at the first of `places` where one is, else the most
    /// recent one from elsewhere.
    pub fn open_first_at(&self, who: PeerKey, places: &[SocketAddr]) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        let open = held.by_peer.get(&who)?.iter().rev();
        let open = open.filter(|c| c.serves(None) && c.outbox.is_open());
        let rank = |c: &&Arc<Connection>| places.iter().position(|place| *place == c.peer);
        open.min_by_key(|c| rank(c).unwrap_or(places.len())).cloned()
    }

    /// The most recent connection this side opened to `who`, or is opening, that
    /// still takes messages.
    pub fn opened_to(&self, who: PeerKey) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        let is_ours = |c: &&Arc<Connection>| c.serves(None) && c.meant_for.is_some();
        held.by_peer.get(&who)?.iter().rev().find(is_ours).cloned()
    }

    /// `connection`, not open yet, sought at `to` from here on: under its number, and
    /// with all that waits on it.
    pub fn moved(&self, connection: &Connection, to: SocketAddr) -> Arc<Connection> {
        let mut sought = connection.sought.clone();
        sought.push(connection.peer);
        let (meant_for, outbox) = (connection.meant_for.clone(), connection.outbox.clone());
        let moved = Connection { id: connection.id, peer: to, meant_for, sought, outbox };
        let moved = Arc::new(moved);
        let mut held = poison::table(&self.held);
        held.unlist(connection);
        held.list(&moved);
        moved
    }

    /// The connection `id`, while it takes messages.
    pub fn get(&self, id: ConnectionId) -> Option<Arc<Connection>> {
        let held = poison::table(&self.held);
        held.by_id.get(&id).filter(|c| c.serves(None)).cloned()
    }

    /// The address of a connection that is open, if any.
    pub fn any_open(&self) -> Option<SocketAddr> {
        let held = poison::table(&self.held);
        held.by_id.values().find(|c| c.outbox.is_open()).map(|c| c.peer)
    }

    pub fn remove(&self, connection: &Connection) {
        poison::table(&self.held).unlist(connection);
    }

    /// Accept no connection any more, and end each one once it is drained.
    pub fn release(&self) {
        let mut held = poison::table(&self.held);
        held.released = true;
        held.by_id.values().for_each(|c| c.outbox.finish());
    }

    /// Give up each connection being opened.
    pub fn cut_unopened(&self) {
        poison::table(&self.held).by_id.values().for_each(|c| c.outbox.cut_unopened());
    }

    /// End each connection open now once it is drained; others open after.
    pub fn finish_open(&self) {
        let held = poison::table(&self.held);
        held.by_id.values().filter(|c| c.outbox.is_open()).for_each(|c| c.outbox.finish());
    }

    /// The messages that wait on every connection.
    pub fn unwritten(&self) -> usize {
        let held: Vec<_> = poison::table(&self.held).by_id.values().cloned().collect();
        held.iter().map(|connection| connection.outbox.unwritten()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_released_endpoint_opens_nothing() {
        let (table, at) = (Table::new(1_024), SocketAddr::from(([192, 0, 2, 5], 5061)));
        let (_, is_new) = table.newest_or_new(at, None).expect("opens");
        assert!(is_new);
        table.release();
        assert!(table.newest_or_new(at, None).is_none());
        assert!(table.add(at, None).is_none());
    }
}
