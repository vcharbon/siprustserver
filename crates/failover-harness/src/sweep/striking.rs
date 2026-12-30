//! How a cell's incident befalls its cluster.

use sip_proxy::Closing;

use super::around::{CLOSED_AFTER, DRAINS_ON_FOR};
use super::Cut;
use crate::cluster::Cluster;
use crate::incident::Incident;
use crate::roles::Placement;
use crate::sweep::At;
use crate::turn_points::{HeldTurn, TurnPoint};
use crate::windows::Strike;

/// Befall the call's owners with `cut`'s incident while `held`, if a turn runs,
/// stands at its turn point, and strike it on the harness. A node the incident
/// kills stays frozen there; any other goes on. Returns the strike.
pub(super) fn strike(
    cluster: &mut Cluster,
    placement: &Placement,
    cut: Cut,
    held: Option<HeldTurn>,
) -> Strike {
    let strike = strike_of(cluster, held.as_ref(), cut);
    cluster.fh.strike(strike);
    let victim = match cut.incident {
        Incident::PrimaryKilled | Incident::UnbackedKilled => {
            cluster.kill(&placement.primary, &placement.backup);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryRebooted => {
            cluster.kill_and_depart(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryKilledUnannounced => {
            cluster.kill_unannounced(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryRestarted => {
            cluster.kill_unannounced(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryVanished => {
            cluster.vanish(placement);
            Some(placement.primary.as_str())
        }
        Incident::LinkReset => {
            cluster
                .fh
                .reset_link(cluster.node(&placement.primary).sip_addr(), cluster.proxy.addr());
            None
        }
        Incident::StalledKilled => {
            cluster.fh.stall(&placement.primary, &placement.backup);
            None
        }
        Incident::BackupKilled => {
            cluster.kill(&placement.backup, &placement.primary);
            Some(placement.backup.as_str())
        }
        Incident::Split | Incident::SplitHealed => {
            cluster.split(placement);
            None
        }
        Incident::ReplicationCut | Incident::ReplicationCutHealed => {
            cluster.fh.partition(&placement.primary, &placement.backup);
            None
        }
        Incident::ProxiesDisagree => {
            cluster.misread(&placement.primary);
            None
        }
        Incident::PrimaryStopped | Incident::PrimaryStoppedAtOnce => None,
        Incident::ProxyKilled => {
            cluster.kill_the_first_proxy();
            None
        }
        Incident::ProxyVanished => {
            cluster.vanish_the_first_proxy();
            None
        }
        Incident::AddressMovedUnnoticed => {
            cluster.move_the_address_unnoticed();
            None
        }
        Incident::ProxyStopped => {
            let closing = Closing { routes_gone_after: CLOSED_AFTER, ..Closing::DEFAULT };
            cluster.move_the_address_unannounced();
            cluster.drain_the_first_proxy(closing, DRAINS_ON_FOR);
            None
        }
        Incident::AddressMoved => {
            cluster.move_the_address();
            None
        }
    };
    if let Some(held) = held.filter(|held| victim != Some(held.node.as_str())) {
        held.release();
    }
    strike
}

/// The strike of `cut`: inside the replication window, but for a kill of the
/// primary, announced or not, at an applied sub-point past which the primary
/// wrote no later turn, or in a silence with every write applied: the backup
/// then holds everything the dead primary did.
fn strike_of(cluster: &Cluster, held: Option<&HeldTurn>, cut: Cut) -> Strike {
    let points = cluster.fh.turn_points();
    let all_applied = match (cut.at, held) {
        (At::Turn(at), Some(held)) => {
            let turns = points.turns(&held.call_ref);
            at.point == TurnPoint::Applied && !turns.iter().skip(at.turn).any(|t| t.wrote)
        }
        _ => points.first_call().is_some_and(|(_, t)| t.iter().all(|t| !t.wrote || t.applied)),
    };
    let in_window = !(cut.incident.kills_the_primary() && all_applied);
    Strike::Incident { incident: cut.incident, in_window }
}
