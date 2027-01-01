//! The system under test at one address on a party's recording: the one the party keeps a
//! connection to. Over TCP the system sends from a port of its connection's own too, and a
//! rule that tells a user agent by its address would read two in it.

use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::Stamped;
use sip_net_testkit::SignalingNetworkEvent;

/// The address the system takes SIP at from the party at the first address, for another it
/// reached that party from; `None` where the system opened no connection from there.
pub type SystemSides = Arc<dyn Fn(SocketAddr, SocketAddr) -> Option<SocketAddr> + Send + Sync>;

/// `events`, each message to or from the system at the address `sides` gives.
pub(super) fn at_one_address(
    mut events: Vec<Stamped<SignalingNetworkEvent>>,
    sides: &SystemSides,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    use SignalingNetworkEvent::{ReEmit, RecvConsumed, RecvItem, SendCalled, SendLost};
    for stamped in &mut events {
        let (bind_key, system) = match &mut stamped.event {
            RecvItem { bind_key, packet, .. } | RecvConsumed { bind_key, packet } => {
                (bind_key, &mut packet.src)
            }
            SendCalled { bind_key, to, .. }
            | ReEmit { bind_key, to, .. }
            | SendLost { bind_key, to, .. } => (bind_key, to),
            _ => continue,
        };
        let party = bind_key.split('#').next().and_then(|at| at.parse().ok());
        if let Some(side) = party.and_then(|party| sides(party, *system)) {
            *system = side;
        }
    }
    events
}
