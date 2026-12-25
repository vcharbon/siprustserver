//! Who a listener lets in, before a byte of a connection is read: how many
//! connections, how many of one address and of one peer, and how fast.
//!
//! An address is counted for as long as nobody proved who is there. A connection
//! that proves its peer leaves the address's count and gives back what it spent of
//! its rate, and counts for its peer instead: a stranger behind a customer's NAT
//! takes nothing of that customer, nor many customers behind one NAT of each other.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

use super::secure::PeerKey;
use crate::poison;

/// So many at once, and then so many a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// 1 at least.
    pub per_second: u32,
    /// 1 at least.
    pub burst: u32,
}

impl Rate {
    /// The time one takes to come back.
    fn each(self) -> Duration {
        Duration::from_secs(1).checked_div(self.per_second).unwrap_or(Duration::MAX)
    }

    fn all_but_one(self) -> Duration {
        self.each().saturating_mul(self.burst.saturating_sub(1))
    }

    fn is_none(self) -> bool {
        self.per_second == 0 || self.burst == 0
    }
}

/// How many connections peers may open to a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorLimits {
    /// The most connections peers opened, those being secured included. What this
    /// side opens is not counted: no number of strangers stops it.
    pub max_connections: usize,
    /// The most of one IP address (of an IPv6 one, its /64) whose peer is not
    /// authenticated: on a listener that secures nothing, all of them.
    pub max_per_address: usize,
    /// How fast such an address may open them.
    pub new_per_address: Rate,
    /// The most one authenticated peer opened. A peer is a name: boxes that share
    /// one share this.
    pub max_per_peer: usize,
    /// How fast it may open them.
    pub new_per_peer: Rate,
}

/// Those a peer's equipment opens as it comes back from an outage, and no flood.
const COMING_BACK: Rate = Rate { per_second: 10, burst: 20 };

impl DoorLimits {
    pub const DEFAULT: Self = Self {
        max_connections: 4_096,
        max_per_address: 16,
        new_per_address: COMING_BACK,
        max_per_peer: 32,
        new_per_peer: COMING_BACK,
    };
}

impl Default for DoorLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl DoorLimits {
    /// The first limit that lets nobody in.
    pub(super) fn closed_by(&self) -> Option<&'static str> {
        let none = [
            ("max_connections", self.max_connections == 0),
            ("max_per_address", self.max_per_address == 0),
            ("new_per_address", self.new_per_address.is_none()),
            ("max_per_peer", self.max_per_peer == 0),
            ("new_per_peer", self.new_per_peer.is_none()),
        ];
        none.into_iter().find(|(_, is_none)| *is_none).map(|(name, _)| name)
    }
}

/// Why a connection was not let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TurnedAway {
    /// Past [`max_connections`](DoorLimits::max_connections).
    Full,
    /// Past [`max_per_address`](DoorLimits::max_per_address).
    AddressFull,
    /// Past [`new_per_address`](DoorLimits::new_per_address).
    AddressRate,
    /// Past [`max_per_peer`](DoorLimits::max_per_peer).
    PeerFull,
    /// Past [`new_per_peer`](DoorLimits::new_per_peer).
    PeerRate,
}

impl TurnedAway {
    /// Every reason, in counter order.
    pub const ALL: [TurnedAway; 5] = [
        TurnedAway::Full,
        TurnedAway::AddressFull,
        TurnedAway::AddressRate,
        TurnedAway::PeerFull,
        TurnedAway::PeerRate,
    ];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            TurnedAway::Full => "full",
            TurnedAway::AddressFull => "address_full",
            TurnedAway::AddressRate => "address_rate",
            TurnedAway::PeerFull => "peer_full",
            TurnedAway::PeerRate => "peer_rate",
        }
    }
}

/// The addresses, or the peers, whose rate is remembered: past half of them the
/// older half is forgotten, whole, so none is ever sought out to make room.
const REMEMBERED: usize = 16_384;

/// The rate of each `K`: when it will have spent nothing.
#[derive(Debug)]
struct Rates<K> {
    rate: Rate,
    recent: HashMap<K, Instant>,
    older: HashMap<K, Instant>,
}

impl<K: Hash + Eq> Rates<K> {
    fn new(rate: Rate) -> Self {
        Self { rate, recent: HashMap::new(), older: HashMap::new() }
    }

    /// Spends one of `who`'s; `false` where it has none left.
    fn take(&mut self, who: K, now: Instant) -> bool {
        let spent_until = self.recent.get(&who).copied();
        let spent_until = spent_until.or_else(|| self.older.remove(&who));
        let from = spent_until.map_or(now, |until| until.max(now));
        let has_one = from.saturating_duration_since(now) <= self.rate.all_but_one();
        let until = if has_one { from.checked_add(self.rate.each()).unwrap_or(from) } else { from };
        if self.recent.len() >= REMEMBERED / 2 && !self.recent.contains_key(&who) {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(who, until);
        has_one
    }

    fn give_back(&mut self, who: &K) {
        let known = self.recent.get_mut(who).or_else(|| self.older.get_mut(who));
        if let Some(until) = known {
            *until = until.checked_sub(self.rate.each()).unwrap_or(*until);
        }
    }
}

/// What stands for all the addresses the host at `address` may take at will: an IPv4
/// address itself, or the first of an IPv6 one's /64.
pub fn site_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(ip) => ip.into(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
    }
}

/// A [`site_of`] an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Site(IpAddr);

impl Site {
    fn of(address: IpAddr) -> Self {
        Self(site_of(address))
    }
}

#[derive(Debug)]
struct Inside {
    all: usize,
    strangers: HashMap<Site, usize>,
    of_peers: HashMap<PeerKey, usize>,
    from_addresses: Rates<Site>,
    by_peers: Rates<PeerKey>,
}

fn enter<K: Hash + Eq>(counts: &mut HashMap<K, usize>, who: K) {
    let count = counts.entry(who).or_default();
    *count = count.saturating_add(1);
}

fn leave<K: Hash + Eq>(counts: &mut HashMap<K, usize>, who: &K) {
    if let Some(count) = counts.get_mut(who) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(who);
        }
    }
}

fn is_past<K: Hash + Eq>(counts: &HashMap<K, usize>, who: &K, max: usize) -> bool {
    counts.get(who).is_some_and(|count| *count >= max)
}

/// The door of one listener.
#[derive(Debug)]
pub(super) struct Door {
    limits: DoorLimits,
    inside: Mutex<Inside>,
}

impl Door {
    pub fn new(limits: DoorLimits) -> Arc<Self> {
        let inside = Inside {
            all: 0,
            strangers: HashMap::new(),
            of_peers: HashMap::new(),
            from_addresses: Rates::new(limits.new_per_address),
            by_peers: Rates::new(limits.new_per_peer),
        };
        Arc::new(Self { limits, inside: Mutex::new(inside) })
    }

    fn inside(&self) -> MutexGuard<'_, Inside> {
        poison::door(&self.inside)
    }

    /// Lets in a connection from `address`, nobody's yet.
    pub fn enter(self: &Arc<Self>, address: IpAddr) -> Result<Guest, TurnedAway> {
        let site = Site::of(address);
        let mut inside = self.inside();
        if !inside.from_addresses.take(site, Instant::now()) {
            return Err(TurnedAway::AddressRate);
        }
        if is_past(&inside.strangers, &site, self.limits.max_per_address) {
            return Err(TurnedAway::AddressFull);
        }
        if inside.all >= self.limits.max_connections {
            return Err(TurnedAway::Full);
        }
        inside.all = inside.all.saturating_add(1);
        enter(&mut inside.strangers, site);
        drop(inside);
        Ok(Guest { door: self.clone(), who: Who::Stranger(site) })
    }

    pub fn count(&self) -> usize {
        self.inside().all
    }
}

#[derive(Debug, Clone, Copy)]
enum Who {
    Stranger(Site),
    Peer(PeerKey),
}

/// A connection let in, until it is dropped.
#[derive(Debug)]
pub(super) struct Guest {
    door: Arc<Door>,
    who: Who,
}

impl Guest {
    /// It is `peer`'s from here on, and no more its address's.
    pub fn is(&mut self, peer: PeerKey) -> Result<(), TurnedAway> {
        let Who::Stranger(site) = self.who else { return Ok(()) };
        let mut inside = self.door.inside();
        if !inside.by_peers.take(peer, Instant::now()) {
            return Err(TurnedAway::PeerRate);
        }
        if is_past(&inside.of_peers, &peer, self.door.limits.max_per_peer) {
            return Err(TurnedAway::PeerFull);
        }
        inside.from_addresses.give_back(&site);
        leave(&mut inside.strangers, &site);
        enter(&mut inside.of_peers, peer);
        self.who = Who::Peer(peer);
        Ok(())
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let mut inside = self.door.inside();
        inside.all = inside.all.saturating_sub(1);
        match self.who {
            Who::Stranger(site) => leave(&mut inside.strangers, &site),
            Who::Peer(peer) => leave(&mut inside.of_peers, &peer),
        }
    }
}

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;
