//! The turn sweep of two proxies (ADR-0089): the call cut at every point of every turn of its
//! primary, most of them amid its messages, by an incident of a proxy. Such a call is promised
//! nothing; it leaves nothing behind, breaks no rule of the audit, and one found quiet is held
//! to its uncut run.

use super::on_connections::OnConnections;
use super::quiet::{prefix, run_point, Paused, Point, PAUSE};
use super::{baseline, At, Front, Incident, Lost, Ran, Ratchet, SweepShape};
use crate::turn_points::TurnAt;
use b2bua::repl::SyncLevel;
use sip_message::Transport;

/// Cut `shape` over `transport` behind two proxies at every turn point of its baseline,
/// `incident` befalling the proxy that holds the address of the side `lost`, and hold the
/// failing cells to `ratchet`.
pub fn proxy_turn_sweep(
    shape: &dyn SweepShape,
    (transport, lost): (Transport, Lost),
    incident: Incident,
    ratchet: &Ratchet,
) {
    let shape = OnConnections { shape, transport, front: Front::TwoProxies(lost) };
    let paused = Paused(&shape, PAUSE);
    let uncut = baseline(&paused, SyncLevel::Applied);
    let prefix = prefix(&shape, "turns", incident);
    let of_a_turn = |(i, turn): (usize, &crate::turn_points::Turn)| -> Vec<Point> {
        let at = |&point| At::Turn(TurnAt { turn: i + 1, point });
        turn.points().iter().map(|point| Point { at: at(point), own: false }).collect()
    };
    let points = uncut.turns.iter().enumerate().flat_map(of_a_turn);
    let run = |point| run_point(&paused, &uncut, incident, point, (&prefix, false));
    let ran: Vec<Ran> = points.map(run).collect();
    eprintln!("{prefix}: {} cells", ran.len());
    super::report::write(&prefix, &ran, 0);
    ratchet.hold(&prefix, &ran, 0, &[]);
}

/// Expand shapes into the turn sweep's tests behind two proxies, one per shape and incident
/// of the proxy that holds the address of the side `$lost`, each holding its cells to the
/// ratchet at `$ratchet` (a path): `$module::<shape>::<incident>`.
#[macro_export]
macro_rules! proxy_turn_sweep {
    ($module:ident over $transport:ident, losing: $lost:ident, ratchet: $ratchet:expr;
     $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod $module {
            #[allow(unused_imports)]
            use super::*;
            use $crate::sweep::{proxy_turns::proxy_turn_sweep, Incident, Lost, Ratchet};
            $(
                mod $name {
                    #[allow(unused_imports)]
                    use super::*;

                    fn run(incident: Incident) {
                        let struck = ($crate::Transport::$transport, Lost::$lost);
                        proxy_turn_sweep(&$shape, struck, incident, &Ratchet::load($ratchet));
                    }

                    #[test]
                    fn proxy_killed() {
                        run(Incident::ProxyKilled);
                    }

                    #[test]
                    fn proxy_vanished() {
                        run(Incident::ProxyVanished);
                    }

                    #[test]
                    fn proxy_stopped() {
                        run(Incident::ProxyStopped);
                    }

                    #[test]
                    fn address_moved() {
                        run(Incident::AddressMoved);
                    }

                    #[test]
                    fn address_moved_unnoticed() {
                        run(Incident::AddressMovedUnnoticed);
                    }
                }
            )+
        }
    };
}
