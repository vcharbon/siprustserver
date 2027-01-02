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

#[cfg(test)]
mod tests {
    use sip_net::UdpPacket;
    use sip_net_testkit::WireStamp;

    use super::*;

    /// What came from the system's own connection, and what the party sent back on it, are
    /// read at its side; another party's, and one from elsewhere, as they crossed.
    #[test]
    fn a_message_on_the_system_s_own_connection_is_read_at_its_side() {
        let at = |host: u8, port: u16| SocketAddr::from(([192, 0, 2, host], port));
        let (party, other, side, own) = (at(1, 6000), at(2, 6000), at(9, 5060), at(9, 40_000));
        let sides: SystemSides =
            Arc::new(move |to, from| (to == party && from == own).then_some(side));
        let came = |to: SocketAddr, from: SocketAddr| SignalingNetworkEvent::RecvItem {
            bind_key: format!("{to}#bob"),
            packet: UdpPacket::unparsed(b"INVITE".to_vec(), from, None),
            disposition: sip_net::RecvDisposition::Delivered,
            wire: WireStamp::of_bytes(b"INVITE"),
        };
        let sent = |to| SignalingNetworkEvent::SendCalled {
            bind_key: party.to_string(),
            to,
            msg: b"SIP/2.0 200 OK".to_vec(),
        };
        let events = [came(party, own), sent(own), came(other, own), came(party, at(8, 40_000))];
        let stamped = |event| Stamped { event, seq: 0, at_ms: 0 };
        let read = at_one_address(events.into_iter().map(stamped).collect(), &sides);
        let system = |one: &Stamped<SignalingNetworkEvent>| match &one.event {
            SignalingNetworkEvent::RecvItem { packet, .. } => packet.src,
            SignalingNetworkEvent::SendCalled { to, .. } => *to,
            other => panic!("{other:?}"),
        };
        let read: Vec<SocketAddr> = read.iter().map(system).collect();
        assert_eq!(read, [side, side, own, at(8, 40_000)]);
    }
}
