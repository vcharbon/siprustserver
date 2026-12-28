//! A cell's tier, measured (ADR-0055 §11): `Off` at level `off`; at level
//! `applied`, `Guaranteed` when a kill, or proxies that disagree on a live
//! primary, struck a cluster every call of which
//! was backed and bootstrapped at every turn up to the strike, no entry of
//! any of them hit the cap, the transaction layer of the node the kill struck
//! sent at its bound, before the strike, nothing it held for a turn of any
//! call on that node but the ones whose delete a backup applied, and the
//! test tampered with no replication stream or replica (a delay whose round
//! trip stays within 90 % of the sync cap is no tampering); `Degraded`
//! otherwise.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use b2bua::repl::SyncLevel;

use super::{Strike, Tier};
use crate::incident::Incident;
use crate::turn_points::{BoundPass, Turn};

/// What a test did to replication that bears on its run's tier: whether it
/// rewrote what replication carries, and the delay in force on each
/// direction between two workers.
#[derive(Debug, Default)]
pub struct Tampering {
    rewritten: AtomicBool,
    /// The delay in ms from one worker to another, by `(from, to)` ordinal.
    delays: Mutex<BTreeMap<(String, String), u64>>,
}

impl Tampering {
    /// The test rewrote what replication carries: a stalled or cut stream, a
    /// rewound or implanted replica.
    pub fn rewrite(&self) {
        self.rewritten.store(true, Ordering::Relaxed);
    }

    /// Every stream from `from` to `to` is delayed by `ms`, in place of any
    /// delay before.
    pub fn delay(&self, from: &str, to: &str, ms: u64) {
        self.delays().insert((from.to_string(), to.to_string()), ms);
    }

    /// Both directions between `a` and `b` are delayed no more: the delays
    /// leave the record, so a tier read after the heal does not see them.
    pub fn heal(&self, a: &str, b: &str) {
        let mut delays = self.delays();
        delays.remove(&(a.to_string(), b.to_string()));
        delays.remove(&(b.to_string(), a.to_string()));
    }

    /// Whether the run is tampered under the sync cap `cap`: it rewrote what
    /// replication carries, or a delay made the round trip between two
    /// workers, both directions summed, pass 90 % of the cap. Past it the
    /// pod or the link is sick, outside the promise of losing one worker
    /// (ADR-0055 §11), whether or not an entry hit the cap; within it the
    /// tier is the one the cap hits measure.
    pub fn tampered(&self, cap: Duration) -> bool {
        if self.rewritten.load(Ordering::Relaxed) {
            return true;
        }
        let delays = self.delays();
        let one_way = |from: &str, to: &str| {
            delays.get(&(from.to_string(), to.to_string())).copied().unwrap_or(0)
        };
        delays.keys().any(|(from, to)| {
            let round_trip = u128::from(one_way(from, to) + one_way(to, from));
            round_trip * 10 > cap.as_millis() * 9
        })
    }

    fn delays(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), u64>> {
        self.delays.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What a tier is measured from.
pub struct Measured<'a> {
    pub level: SyncLevel,
    pub strike: Strike,
    /// Every call's turns at its primary when the incident struck.
    pub at_strike: &'a [(String, Vec<Turn>)],
    /// Every call's turns at its primary at the end of the run.
    pub at_end: &'a [(String, Vec<Turn>)],
    /// The test stalled or cut a replication stream, or rewrote a replica,
    /// at any point of the run, or a delay past 90 % of the sync cap's round
    /// trip is in force when the tier is read (a healed delay is no longer
    /// in the record): what a backup holds is not what its turns report, or
    /// the link is outside the promise.
    pub tampered: bool,
    /// Every node whose transaction layer sent messages held for a turn of a
    /// call at their bound, before that turn's write, up to the strike, with
    /// the call.
    pub bound_passes: &'a [BoundPass],
}

/// The tier `m` places a cell in.
pub fn measure(m: &Measured<'_>) -> Tier {
    if m.level == SyncLevel::Off {
        return Tier::Off;
    }
    let eligible = m.strike.incident().is_some_and(may_stand_guaranteed);
    let backed = m.at_strike.iter().all(|(_, turns)| turns.iter().all(|t| t.backed));
    let placed = m.at_strike.first().and_then(|(c, _)| call::call_ref_primary(c));
    let bound_passed = m.bound_passes.iter().any(|p| struck(m.strike, placed, &p.node));
    let capped = bound_passed || m.at_end.iter().any(|(_, turns)| turns.iter().any(Turn::cap_hit));
    if eligible && backed && !capped && !m.tampered {
        Tier::Guaranteed
    } else {
        Tier::Degraded
    }
}

/// Whether a cell `incident` struck may stand in the Guaranteed tier: a kill
/// of a node of a backed call, proxies that disagree on a live primary,
/// which loses no worker and routes part of the call through its backup, a
/// lost connection between two live nodes, a primary that stops on purpose, or
/// what befalls a proxy alone.
fn may_stand_guaranteed(incident: Incident) -> bool {
    incident.kills()
        || incident.is_planned()
        || incident.strikes_a_proxy()
        || matches!(incident, Incident::ProxiesDisagree | Incident::LinkReset)
}

/// Whether `node` is one `strike` kills: the primary of the call the test
/// placed first, `placed`, for a kill of the primary, any other node for a
/// kill of its backup. Held messages a surviving node sent at their bound
/// lose nothing.
fn struck(strike: Strike, placed: Option<&str>, node: &str) -> bool {
    let Some(placed) = placed else { return true };
    match strike.incident() {
        Some(incident) if incident.kills_the_primary() => node == placed,
        Some(Incident::BackupKilled) => node != placed,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::turn_points::Released;

    fn turn(backed: bool, released: Option<Released>, capped_by_harness: bool) -> Turn {
        Turn {
            version: (1, 0),
            wrote: true,
            on_request: true,
            on_answer: false,
            called_out: false,
            released,
            capped_by_harness,
            applied: true,
            backed,
        }
    }

    fn calls(turns: Vec<Turn>) -> Vec<(String, Vec<Turn>)> {
        vec![("b1|c1|f1".to_string(), turns)]
    }

    fn tier(
        level: SyncLevel,
        incident: Incident,
        at: &[(String, Vec<Turn>)],
        tampered: bool,
    ) -> Tier {
        let strike = Strike::from(incident);
        measure(&Measured { level, strike, at_strike: at, at_end: at, tampered, bound_passes: &[] })
    }

    fn pass(node: &str, call_ref: &str) -> BoundPass {
        BoundPass { node: node.to_string(), call_ref: Some(call_ref.to_string()) }
    }

    fn tier_after(incident: Incident, passes: &[BoundPass]) -> Tier {
        let at = calls(vec![turn(true, Some(Released::Applied), false)]);
        measure(&Measured {
            level: SyncLevel::Applied,
            strike: Strike::from(incident),
            at_strike: &at,
            at_end: &at,
            tampered: false,
            bound_passes: passes,
        })
    }

    #[test]
    fn a_bound_pass_on_the_node_the_kill_strikes_is_degraded() {
        let on_primary = [pass("b1", "b1|c2|f2")];
        let on_backup = [pass("b2", "b1|c2|f2")];
        for incident in
            [Incident::PrimaryKilled, Incident::PrimaryKilledUnannounced, Incident::PrimaryRebooted]
        {
            assert_eq!(tier_after(incident, &on_primary), Tier::Degraded, "{incident:?}");
        }
        assert_eq!(tier_after(Incident::BackupKilled, &on_backup), Tier::Degraded);
    }

    #[test]
    fn a_bound_pass_on_a_node_the_kill_spares_keeps_it_guaranteed() {
        let on_primary = [pass("b1", "b1|c1|f1")];
        // The backup's copy of a call it took over sent at the bound.
        let on_backup = [pass("b2", "b1|c1|f1")];
        // A call the other worker is primary of, whose backup the kill spares.
        let elsewhere = [pass("b2", "b2|c9|f9")];
        assert_eq!(tier_after(Incident::PrimaryKilled, &on_backup), Tier::Guaranteed);
        assert_eq!(tier_after(Incident::PrimaryRebooted, &elsewhere), Tier::Guaranteed);
        assert_eq!(tier_after(Incident::BackupKilled, &on_primary), Tier::Guaranteed);
    }

    #[test]
    fn a_backed_kill_without_a_cap_hit_is_guaranteed() {
        let at = calls(vec![turn(true, Some(Released::Applied), false)]);
        assert_eq!(tier(SyncLevel::Applied, Incident::PrimaryKilled, &at, false), Tier::Guaranteed);
        assert_eq!(tier(SyncLevel::Applied, Incident::BackupKilled, &at, false), Tier::Guaranteed);
    }

    #[test]
    fn the_harness_hold_and_a_lost_backup_are_no_cap_hit() {
        let at = calls(vec![
            turn(true, Some(Released::Capped), true),
            turn(true, Some(Released::BackupLost), false),
        ]);
        assert_eq!(tier(SyncLevel::Applied, Incident::PrimaryKilled, &at, false), Tier::Guaranteed);
    }

    #[test]
    fn an_unbacked_turn_a_cap_hit_or_a_tampered_stream_is_degraded() {
        let unbacked = calls(vec![turn(false, Some(Released::AtOnce), false)]);
        let capped = calls(vec![turn(true, Some(Released::Capped), false)]);
        let fine = calls(vec![turn(true, Some(Released::Applied), false)]);
        let at = SyncLevel::Applied;
        assert_eq!(tier(at, Incident::PrimaryKilled, &unbacked, false), Tier::Degraded);
        assert_eq!(tier(at, Incident::PrimaryKilled, &capped, false), Tier::Degraded);
        assert_eq!(tier(at, Incident::PrimaryKilled, &fine, true), Tier::Degraded);
        assert_eq!(tier(at, Incident::ReplicationCut, &fine, false), Tier::Degraded, "no kill");
    }

    const CAP: Duration = Duration::from_millis(100);

    /// 45 ms each way is a 90 ms round trip, 90 % of a 100 ms cap: within
    /// the promise. One ms more either way, or a stream rewritten, is not.
    #[test]
    fn a_round_trip_past_90_percent_of_the_cap_is_tampered() {
        let t = Tampering::default();
        assert!(!t.tampered(CAP));
        t.delay("b1", "b2", 45);
        t.delay("b2", "b1", 45);
        assert!(!t.tampered(CAP));
        t.delay("b2", "b1", 46);
        assert!(t.tampered(CAP));
        t.heal("b2", "b1");
        assert!(!t.tampered(CAP), "a heal lifts both directions");
        t.delay("b1", "b3", 91);
        assert!(t.tampered(CAP), "one direction alone");
        let rewritten = Tampering::default();
        rewritten.rewrite();
        assert!(rewritten.tampered(CAP));
    }

    #[test]
    fn only_a_kill_or_disagreeing_proxies_is_guaranteed_and_off_is_off() {
        let fine = calls(vec![turn(true, Some(Released::Applied), false)]);
        for incident in [Incident::Split, Incident::SplitHealed, Incident::StalledKilled] {
            assert_eq!(tier(SyncLevel::Applied, incident, &fine, false), Tier::Degraded);
        }
        let disagree = Incident::ProxiesDisagree;
        assert_eq!(tier(SyncLevel::Applied, disagree, &fine, false), Tier::Guaranteed);
        let unbacked = calls(vec![turn(false, Some(Released::AtOnce), false)]);
        assert_eq!(tier(SyncLevel::Applied, disagree, &unbacked, false), Tier::Degraded);
        assert_eq!(tier(SyncLevel::Off, Incident::PrimaryKilled, &fine, false), Tier::Off);
    }
}
