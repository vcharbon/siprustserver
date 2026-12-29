//! The crate's named locks (ADR-0051 §7): every [`crate::queue::PacketQueue`]
//! takes its state under `packet_queue`, a stream endpoint whom it let in, whom it opened
//! connections to, the strangers it is securing, its connections,
//! what they received and what each has to write under theirs, an end of a link its
//! lines under `link`, a node the peers it
//! counts under `traffic`, a limit what each spent under `peer_rates`, and a poisoned one is recovered and
//! counted (`sip_net_poisoned_lock_recoveries_total{lock}`).

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use lock_poison::Recoveries;
use metric_catalogue::{Dim, Family, Labels};

const LINK: &str = "link";
const PACKET_QUEUE: &str = "packet_queue";
const PEER_RATES: &str = "peer_rates";
const STREAM_DIALS: &str = "stream_dials";
const STREAM_DOOR: &str = "stream_door";
const STREAM_INBOUND: &str = "stream_inbound";
const STREAM_OUTBOX: &str = "stream_outbox";
const STREAM_SECURINGS: &str = "stream_securings";
const STREAM_TABLE: &str = "stream_table";
const TRAFFIC: &str = "traffic";

/// Every lock name, in counter order: the `lock` label's values.
pub const LOCKS: [&str; 10] = [
    LINK,
    PACKET_QUEUE,
    PEER_RATES,
    STREAM_DIALS,
    STREAM_DOOR,
    STREAM_INBOUND,
    STREAM_OUTBOX,
    STREAM_SECURINGS,
    STREAM_TABLE,
    TRAFFIC,
];

/// The recoveries of the crate's locks in this process.
pub static RECOVERIES: Recoveries<{ LOCKS.len() }> = Recoveries::new(LOCKS);

/// Lock what an end of a link holds.
pub(crate) fn link<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, LINK)
}

/// Lock a queue's state `m`.
pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, PACKET_QUEUE)
}

/// Lock what the peers spent of their rates.
pub(crate) fn peer_rates<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, PEER_RATES)
}

/// Lock the connections a stream listener opened.
pub(crate) fn dials<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_DIALS)
}

/// Lock the strangers whose connections are being secured.
pub(crate) fn securings<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_SECURINGS)
}

/// Lock whom a stream listener let in.
pub(crate) fn door<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_DOOR)
}

/// Lock what connections received and nobody took.
pub(crate) fn inbound<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_INBOUND)
}

/// Lock what waits to be written on a connection.
pub(crate) fn outbox<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_OUTBOX)
}

/// Lock a stream endpoint's connections.
pub(crate) fn table<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, STREAM_TABLE)
}

/// Read the peers a node counts apart.
pub(crate) fn read_traffic<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    RECOVERIES.read(rw, TRAFFIC)
}

/// Lock the peers a node counts apart.
pub(crate) fn write_traffic<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    RECOVERIES.write(rw, TRAFFIC)
}

/// The recoveries, by lock.
pub const POISONED_LOCK_RECOVERIES: Family = Family::counter(
    "sip_net_poisoned_lock_recoveries_total",
    Labels::Product(&[Dim::new("lock", &LOCKS)]),
    "UDP endpoint locks a panic poisoned, taken as they stood and cleared (process-wide), by lock — expected 0",
);

/// The families this module renders, in exposition order.
pub const FAMILIES: &[Family] = &[POISONED_LOCK_RECOVERIES];

/// Prometheus exposition of [`FAMILIES`], appended by a runner's `/metrics`.
pub fn prometheus_text() -> String {
    let mut s = String::new();
    POISONED_LOCK_RECOVERIES.render(&mut s, |series| RECOVERIES.count_at(series.at(0)));
    s
}
