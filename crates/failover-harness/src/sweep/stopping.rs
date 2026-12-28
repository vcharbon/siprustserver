//! A primary that stops on purpose (ADR-0031 case 1), as its host does it: its endpoint
//! reads terminating, it drains, closes once drained, and leaves the slice. The parties
//! talk on meanwhile.

use std::collections::BTreeMap;
use std::time::Duration;

use b2bua::drain::DrainBounds;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::at::{At, ExitAt};
use super::quiet::Point;
use super::{Baseline, Ran};
use crate::cluster::Cluster;
use crate::harness::PendingDrain;
use crate::incident::Incident;
use crate::turn_points::TurnAt;

/// How often the exit is looked at.
const POLL: Duration = Duration::from_millis(1);

/// How long after its process is gone the endpoint of a worker leaves the slice.
const DEPARTS_AFTER: Duration = Duration::from_secs(1);

/// How long before an exchange begins and after it ends an exit is still of it.
const AROUND_MS: u64 = 3;

/// The bounds of a planned exit, the worker's defaults.
const BOUNDS: DrainBounds = DrainBounds {
    grace: Duration::from_millis(8_000),
    accept: Duration::from_millis(2_600),
    floor: Duration::from_millis(2_600),
    release_flush: Duration::from_millis(3_000),
    cdr_flush: Duration::from_millis(3_000),
    head_read: Duration::from_millis(3_000),
};

/// How long a primary with no window to wait for goes on serving: its exit comes then,
/// where its backup holds the call.
const AT_ONCE: Duration = Duration::from_millis(100);

/// The bounds `incident` stops the primary within; `None` where it does not stop it.
fn bounds_of(incident: Incident) -> Option<DrainBounds> {
    let at_once = DrainBounds { accept: Duration::ZERO, floor: AT_ONCE, ..BOUNDS };
    match incident {
        Incident::PrimaryStopped => Some(BOUNDS),
        Incident::PrimaryStoppedAtOnce => Some(at_once),
        _ => None,
    }
}

/// Adds to `points` the cuts of `incident`, one that stops the primary on purpose, while a
/// message of the call is on its way: the sub-points of every turn of `uncut`, and, with no
/// window to wait for, the instants whose exit comes at each millisecond of each exchange.
pub(super) fn cut_amid_messages(incident: Incident, uncut: &Baseline, points: &mut Vec<Point>) {
    let Some(bounds) = bounds_of(incident) else { return };
    let of_turns = uncut.turns.iter().enumerate().flat_map(|(i, turn)| {
        turn.points().iter().map(move |&point| At::Turn(TurnAt { turn: i + 1, point }))
    });
    let of_exits = (bounds.floor == AT_ONCE).then(|| exits_in_exchanges(uncut));
    for at in of_turns.chain(of_exits.into_iter().flatten()) {
        if points.iter().all(|point| point.at != at) {
            points.push(Point { at, own: false });
        }
    }
}

/// Each instant to stop at for the exit to come at each millisecond of each exchange that
/// follows a silence of `uncut`, and [`AROUND_MS`] on both sides.
fn exits_in_exchanges(uncut: &Baseline) -> Vec<At> {
    let ends = uncut.silences.iter().skip(1).map(|next| next.from_ms).chain([uncut.over_ms]);
    let exchanges = uncut.silences.iter().zip(ends).enumerate();
    let exits = exchanges.flat_map(|(i, (silence, until_ms))| {
        let from_ms = silence.until_ms.saturating_sub(AROUND_MS);
        (from_ms..=until_ms + AROUND_MS).map(move |exit_ms| {
            At::Exit(ExitAt {
                exchange: i + 1,
                into: Duration::from_millis(exit_ms - from_ms),
                after_placement: Duration::from_millis(exit_ms).saturating_sub(AT_ONCE),
            })
        })
    });
    exits.collect()
}

/// What an exit on purpose met.
#[derive(Clone, Copy, Debug, Default)]
pub struct MetByTheExit {
    /// The primary asked the proxy for no more.
    pub asked: bool,
    /// The primary read a message as it asked.
    pub crossed: bool,
    /// The proxy gave the backup a message it had kept for the primary.
    pub kept: bool,
    /// How long after it asked its process was gone: what a kept message waited at most.
    pub held_for: Option<Duration>,
}

/// How long a message is kept at most: with nothing slow, a primary has read its links to
/// their end, checked its backup again and left within this.
const HELD_WITHIN: Duration = Duration::from_millis(100);

/// Panics where a primary among `ran` left without asking the proxy for no more, or long
/// after it asked, or where
/// none of the exits made amid an exchange met a message, crossed or kept: they then test
/// nothing.
pub(super) fn assert_met(prefix: &str, incident: Incident, ran: &[Ran]) {
    if !incident.is_planned() {
        return;
    }
    let mut met: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for cell in ran {
        let by = cell.measured.met_by_the_exit;
        assert!(by.asked, "{}: the primary left without asking", cell.name);
        let is_soon = by.held_for.is_some_and(|held| held <= HELD_WITHIN);
        assert!(is_soon, "{}: the primary was gone {:?} after it asked", cell.name, by.held_for);
        if let At::Exit(at) = cell.at {
            let (crossed, kept) = met.entry(at.exchange).or_default();
            *crossed += usize::from(by.crossed);
            *kept += usize::from(by.kept);
        }
    }
    if !met.is_empty() {
        eprintln!("{prefix}: exits with a message (crossed, kept), by exchange: {met:?}");
        let is_met = |(crossed, kept): &(usize, usize)| crossed + kept > 0;
        assert!(met.values().any(is_met), "{prefix}: no exit met a message");
    }
}

enum Phase {
    Draining(PendingDrain),
    Closing(JoinHandle<()>),
    /// Its process is gone, its endpoint still in the slice.
    Gone,
}

/// An exit under way.
pub(super) struct Stopping {
    phase: Phase,
    bounds: DrainBounds,
    pub(super) poll_at: Instant,
    pub(super) asked_ms: Option<u64>,
    /// How long after that its process was gone.
    pub(super) held_for: Option<Duration>,
}

impl Stopping {
    /// The exit of `primary` begun now, where `incident` is one.
    pub(super) fn begin(cluster: &mut Cluster, primary: &str, incident: Incident) -> Option<Self> {
        let bounds = bounds_of(incident)?;
        cluster.fh.withdraw_routing(primary);
        let drain = cluster.node(primary).begin_drain_detached(bounds);
        Some(Self {
            phase: Phase::Draining(drain),
            bounds,
            poll_at: Instant::now(),
            asked_ms: None,
            held_for: None,
        })
    }

    /// Goes on with the exit of `primary`; whether it has left the slice.
    pub(super) async fn is_over(&mut self, cluster: &mut Cluster, primary: &str) -> bool {
        self.poll_at = Instant::now() + POLL;
        if self.asked_ms.is_none() && cluster.proxy.link_counters().left > 0 {
            self.asked_ms = u64::try_from(cluster.fh.clock().now_ms()).ok();
        }
        match &mut self.phase {
            Phase::Draining(drain) => {
                if drain.poll().is_some() {
                    let node = cluster.node_mut(primary);
                    self.phase = Phase::Closing(node.begin_exit(self.bounds));
                }
                false
            }
            Phase::Closing(closing) if closing.is_finished() => {
                closing.await.expect("the exit ends whole");
                cluster.node_mut(primary).exited();
                let now_ms = u64::try_from(cluster.fh.clock().now_ms()).ok();
                let held_ms = now_ms.zip(self.asked_ms).map(|(now, asked)| now - asked);
                self.held_for = held_ms.map(Duration::from_millis);
                self.poll_at = Instant::now() + DEPARTS_AFTER;
                self.phase = Phase::Gone;
                false
            }
            Phase::Gone => {
                cluster.fh.depart(primary);
                true
            }
            Phase::Closing(_) => false,
        }
    }
}
