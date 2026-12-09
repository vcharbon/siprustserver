//! Parties behind a port-translating NAT (RFC 3581): a drawn party names a
//! sent-by port no socket of its own listens on and asks for `rport`, while it
//! sends from and listens on its socket. Every response to it is owed at the
//! source its request came from (RFC 3261 §18.2.2, RFC 3581 §4).

use std::net::SocketAddr;

use scenario_harness::actor::ActorCall;

use crate::{FuzzConfig, Rng};

/// The ports a translated party's Via names: below the kernel's ephemeral
/// range, which the harness's port-0 binds draw from.
const ADVERTISED_PORTS: std::ops::Range<u16> = 29_000..30_000;

/// Each party of `call` behind a NAT `config.nat_pct` percent of the time, on
/// its own IP and a drawn port, named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    for actor in &mut call.actors {
        if !rng.chance(config.nat_pct) {
            continue;
        }
        let span = u64::from(ADVERTISED_PORTS.end - ADVERTISED_PORTS.start);
        let port = ADVERTISED_PORTS.start + rng.below(span) as u16;
        actor.agent.advertise(SocketAddr::new(actor.agent.addr().ip(), port));
        notes.push(format!("nat({}):{port}", actor.role));
    }
}
