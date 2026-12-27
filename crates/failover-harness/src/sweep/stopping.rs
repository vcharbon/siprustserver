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

/// Panics where none of the exits `ran` made amid an exchange had a message on its way to
/// the primary: they then test nothing.
pub(super) fn assert_met(prefix: &str, ran: &[Ran]) {
    let mut met: BTreeMap<usize, usize> = BTreeMap::new();
    for cell in ran {
        if let At::Exit(at) = cell.at {
            *met.entry(at.exchange).or_default() += usize::from(cell.measured.met_the_exit);
        }
    }
    if !met.is_empty() {
        eprintln!("{prefix}: exits that met a message, by exchange: {met:?}");
        assert!(met.values().any(|cells| *cells > 0), "{prefix}: no exit met a message");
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
    pub(super) drained_ms: Option<u64>,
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
            drained_ms: None,
        })
    }

    /// Goes on with the exit of `primary`; whether it has left the slice.
    pub(super) async fn is_over(&mut self, cluster: &mut Cluster, primary: &str) -> bool {
        self.poll_at = Instant::now() + POLL;
        match &mut self.phase {
            Phase::Draining(drain) => {
                if drain.poll().is_some() {
                    self.drained_ms = u64::try_from(cluster.fh.clock().now_ms()).ok();
                    let node = cluster.node_mut(primary);
                    self.phase = Phase::Closing(node.begin_exit(self.bounds));
                }
                false
            }
            Phase::Closing(closing) if closing.is_finished() => {
                closing.await.expect("the exit ends whole");
                cluster.node_mut(primary).exited();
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
