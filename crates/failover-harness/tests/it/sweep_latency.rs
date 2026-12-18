//! The failover sweep's latency cells (ADR-0055 §11), in the sweep lane: the
//! plain call with its replication streams delayed each way, cut by each
//! kill at `applied` and held to `failover-sweep.ratchet`. At 45 ms each way
//! the round trip stays within 90 % of the 100 ms sync cap, and every cell
//! whose caller was answered at the strike stays Guaranteed; at 60 ms it
//! passes the cap, and no cell is (the ratchet counts none).

mod failover_sweep {
    use failover_harness::sweep::catalogue::DelayedBasic;
    use failover_harness::sweep::{sweep, Incident, Ratchet, SyncLevel};

    /// Cut the plain call delayed `one_way_ms` each way, named `id`, by
    /// `incident` at `applied`.
    fn run(id: &'static str, one_way_ms: u64, incident: Incident) {
        let ratchet = Ratchet::load(concat!(env!("CARGO_MANIFEST_DIR"), "/failover-sweep.ratchet"));
        sweep(&DelayedBasic { id, one_way_ms }, incident, SyncLevel::Applied, &ratchet);
    }

    macro_rules! kills {
        ($module:ident, $id:literal, $ms:literal) => {
            mod $module {
                use super::*;

                #[test]
                fn primary_killed() {
                    run($id, $ms, Incident::PrimaryKilled);
                }

                #[test]
                fn primary_killed_unannounced() {
                    run($id, $ms, Incident::PrimaryKilledUnannounced);
                }

                #[test]
                fn primary_rebooted() {
                    run($id, $ms, Incident::PrimaryRebooted);
                }

                #[test]
                fn backup_killed() {
                    run($id, $ms, Incident::BackupKilled);
                }
            }
        };
    }

    kills!(basic_45ms, "basic-45ms", 45);
    kills!(basic_60ms, "basic-60ms", 60);
}
