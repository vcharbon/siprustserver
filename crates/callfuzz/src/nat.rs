//! Parties behind a port-translating NAT (RFC 3581): a drawn party names a
//! sent-by port no socket of its own listens on and asks for `rport`, while it
//! sends from and listens on its socket. Every response to it is owed at the
//! source its request came from (RFC 3261 §18.2.2, RFC 3581 §4).

use std::net::SocketAddr;

use scenario_harness::actor::ActorSpec;

use crate::{FuzzConfig, Rng};

/// The ports a translated party's Via names: below the kernel's ephemeral
/// range, which the harness's port-0 binds draw from.
const ADVERTISED_PORTS: std::ops::Range<u16> = 29_000..30_000;

/// `actor` behind a NAT, on its own IP and a drawn port, named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let span = u64::from(ADVERTISED_PORTS.end - ADVERTISED_PORTS.start);
    let port = ADVERTISED_PORTS.start + rng.below(span) as u16;
    let note = format!("nat({}):{port}", actor.role);
    if config.only.keeps(&note) {
        actor.agent.advertise(SocketAddr::new(actor.agent.addr().ip(), port));
        notes.push(note);
    }
}
