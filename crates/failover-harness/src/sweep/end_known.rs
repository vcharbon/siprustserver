//! Whether a surviving copy knows a cell's call ended (R3's limiter clause):
//! a copy that knows owes the call's release, and where none does the
//! limiter's lease frees its set, as without HA (R2).

use crate::incident::Incident;
use crate::turn_points::Turn;
use crate::windows::Tier;

/// What a cell measured that tells whether a surviving copy knows its call
/// ended.
pub(super) struct Survival<'a> {
    pub incident: Incident,
    pub tier: Option<Tier>,
    /// The dead primary's turns, each applied at the backup or not.
    pub dead: &'a [Turn],
    /// A living worker sent a message that ends the call after the strike:
    /// a surviving copy knows the end.
    pub a_survivor_saw_the_end: bool,
    /// The lease freed a set before the parties were done: a call still up
    /// went uncounted, which no lost end explains.
    pub lapsed_while_up: bool,
}

/// Whether no surviving copy knows the call ended: the primary died, and
/// either no backup applied any write of its call, or, outside the
/// Guaranteed tier, the call ended through it, its last write never applied
/// and no survivor seeing the end after the strike, the lease lapsing only
/// once the parties were done.
pub(super) fn no_copy_knows_the_end(s: &Survival<'_>) -> bool {
    let primary_died = s.incident.kills_the_primary() || s.incident.loses_the_call();
    if !primary_died {
        return false;
    }
    let no_copy = !s.dead.iter().any(|t| t.applied);
    let end_lost = s.tier != Some(Tier::Guaranteed)
        && last_write_unapplied(s.dead)
        && !s.a_survivor_saw_the_end
        && !s.lapsed_while_up;
    no_copy || end_lost
}

/// Whether the last of the dead primary's turns `dead` that wrote never
/// reached the backup: the survivor's record lacks it.
pub(super) fn last_write_unapplied(dead: &[Turn]) -> bool {
    dead.iter().rev().find(|t| t.wrote).is_some_and(|t| !t.applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn turn(applied: bool) -> Turn {
        Turn {
            version: (1, 0),
            wrote: true,
            on_request: true,
            on_answer: false,
            called_out: false,
            released: None,
            capped_by_harness: false,
            applied,
            backed: true,
        }
    }

    /// The call's first turns reached the backup, its last, the end, did not.
    fn end_unapplied() -> Vec<Turn> {
        vec![turn(true), turn(false)]
    }

    fn survival(tier: Tier, dead: &[Turn]) -> Survival<'_> {
        Survival {
            incident: Incident::PrimaryKilledUnannounced,
            tier: Some(tier),
            dead,
            a_survivor_saw_the_end: false,
            lapsed_while_up: false,
        }
    }

    #[test]
    fn an_end_lost_with_the_primary_outside_the_guaranteed_tier_is_known_to_no_copy() {
        let dead = end_unapplied();
        assert!(no_copy_knows_the_end(&survival(Tier::Off, &dead)));
        assert!(no_copy_knows_the_end(&survival(Tier::Degraded, &dead)));
    }

    /// In the Guaranteed tier every write reached the backup before its
    /// effects left: a backup lacking the end still owes the release.
    #[test]
    fn a_guaranteed_cell_whose_backup_lacks_the_end_owes_its_release() {
        let dead = end_unapplied();
        assert!(!no_copy_knows_the_end(&survival(Tier::Guaranteed, &dead)));
    }

    #[test]
    fn a_copy_that_holds_the_end_took_the_traffic_or_lapsed_a_live_call_owes_its_release() {
        let applied = [turn(true), turn(true)];
        assert!(!no_copy_knows_the_end(&survival(Tier::Off, &applied)));
        let dead = end_unapplied();
        let reached = Survival { a_survivor_saw_the_end: true, ..survival(Tier::Off, &dead) };
        assert!(!no_copy_knows_the_end(&reached));
        let up = Survival { lapsed_while_up: true, ..survival(Tier::Degraded, &dead) };
        assert!(!no_copy_knows_the_end(&up));
    }

    #[test]
    fn no_applied_write_is_no_copy_in_any_tier_and_a_spared_primary_keeps_its_copy() {
        let unapplied = [turn(false)];
        assert!(no_copy_knows_the_end(&survival(Tier::Guaranteed, &unapplied)));
        let backup_killed =
            Survival { incident: Incident::BackupKilled, ..survival(Tier::Off, &[]) };
        assert!(!no_copy_knows_the_end(&backup_killed));
    }
}
