//! The crate's named locks (ADR-0051 §7): every [`crate::queue::PacketQueue`]
//! takes its state under `packet_queue`, a stream endpoint its connections,
//! what they received and what each has to write under theirs, and a poisoned one is recovered and
//! counted (`sip_net_poisoned_lock_recoveries_total{lock}`).

use std::sync::{Mutex, MutexGuard};

use lock_poison::Recoveries;
use metric_catalogue::{Dim, Family, Labels};

const PACKET_QUEUE: &str = "packet_queue";
const STREAM_INBOUND: &str = "stream_inbound";
const STREAM_OUTBOX: &str = "stream_outbox";
const STREAM_TABLE: &str = "stream_table";

/// Every lock name, in counter order: the `lock` label's values.
pub const LOCKS: [&str; 4] = [PACKET_QUEUE, STREAM_INBOUND, STREAM_OUTBOX, STREAM_TABLE];

/// The recoveries of the crate's locks in this process.
pub static RECOVERIES: Recoveries<{ LOCKS.len() }> = Recoveries::new(LOCKS);

/// Lock a queue's state `m`.
pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    RECOVERIES.mutex(m, PACKET_QUEUE)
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
