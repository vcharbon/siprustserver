//! **The sweep's disagreeing proxies reach the live primary through its
//! backup.** The `basic` cell struck by [`Incident::ProxiesDisagree`] once
//! its first turn's effects left: the callee's flow reaches the proxy
//! instance that reads the live primary dead, which routes the callee's
//! answers to the backup; the backup's replication stream hears the primary,
//! so it relays each to it (ADR-0047 D1), and the cell equals the uncut run
//! ([`sweep::replay_capture`] panics otherwise).
//!
//! ```text
//!   alice ─INVITE─▶ proxy-a ─▶ b1 ─▶ bob          proxy-b reads b1 dead
//!   bob ─180, 200─▶ proxy-b ─▶ b2 ─relay─▶ b1 ─▶ proxy-a ─▶ alice
//! ```

use std::net::SocketAddr;

use failover_harness::cluster::{PROXY, WORKERS};
use failover_harness::sweep::catalogue::Basic;
use failover_harness::sweep::{self, Incident, SyncLevel, BOB};
use failover_harness::{TurnAt, TurnPoint};
use sip_net_testkit::RecordedSipEntry;

fn addr(at: &str) -> SocketAddr {
    at.parse().expect("an address")
}

/// When the first datagram `from` sent to `to` on `from_lane`, when stated,
/// left: `None` when none did.
fn first_sent(
    entries: &[RecordedSipEntry],
    from: SocketAddr,
    from_lane: Option<&str>,
    to: SocketAddr,
) -> Option<u64> {
    entries
        .iter()
        .filter(|e| e.from == from && e.to == to)
        .filter(|e| from_lane.is_none_or(|lane| e.from_lane.as_deref() == Some(lane)))
        .map(|e| e.sent_ms)
        .min()
}

#[test]
fn the_callees_answers_cross_the_misreading_proxy_to_the_backup_which_relays_them() {
    let at = TurnAt { turn: 1, point: TurnPoint::Left };
    let entries =
        sweep::replay_capture(&Basic, Incident::ProxiesDisagree, SyncLevel::Applied, at, None);
    let (proxy, primary, backup) = (addr(PROXY), addr(WORKERS[0].1), addr(WORKERS[1].1));
    let lane_b = format!("{PROXY}#proxy-b");
    let from_bob = entries.iter().any(|e| {
        e.from == addr(BOB) && e.to == proxy && e.to_lane.as_deref() == Some(lane_b.as_str())
    });
    assert!(from_bob, "the callee's flow reaches proxy-b");
    let to_backup = first_sent(&entries, proxy, Some(&lane_b), backup)
        .expect("proxy-b routes the callee's answers to the backup");
    let relayed = first_sent(&entries, backup, None, primary).is_some_and(|at| at >= to_backup);
    assert!(relayed, "the backup relays them to the primary");
}
