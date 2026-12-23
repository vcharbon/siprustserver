//! What carries the SIP of a run: UDP, or connections when
//! `SCENARIO_TRANSPORT=tcp` replays the scenarios over them.

use std::io::Write;
use std::net::SocketAddr;

use sip_message::Transport;
use sip_net::UdpEndpoint;
use sip_net_testkit::{SimulatedSignalingNetwork, StreamBinds};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Carrier {
    Udp,
    Connections,
    /// Connections at these addresses, UDP elsewhere.
    ConnectionsAt(Vec<SocketAddr>),
}

impl Carrier {
    fn asked() -> Self {
        Self::named(std::env::var("SCENARIO_TRANSPORT").as_deref().unwrap_or("udp"))
    }

    fn named(transport: &str) -> Self {
        match transport {
            "udp" => Self::Udp,
            "tcp" => Self::Connections,
            other => panic!("SCENARIO_TRANSPORT is udp or tcp, not {other}"),
        }
    }

    /// The carrier the environment asks for, except that a run which needs
    /// datagrams keeps UDP and says why.
    pub fn asked_over(net: &SimulatedSignalingNetwork) -> Self {
        Self::asked().unless(net.needs_datagrams())
    }

    /// The carrier the environment asks for, except on a network the harness
    /// did not make: other sockets may be bound there, which reach UDP only.
    pub fn asked_on_lent_network() -> Self {
        Self::asked().unless(Some("its caller lent the network"))
    }

    fn unless(self, needs_datagrams: Option<&str>) -> Self {
        if self == Self::Udp {
            return self;
        }
        let Some(reason) = needs_datagrams else {
            note("over connections");
            return self;
        };
        eprintln!("[harness] this run is kept on UDP: {reason}");
        note(&format!("kept on UDP: {reason}"));
        Self::Udp
    }

    /// The SIP endpoints of the run bound as stream listeners.
    pub fn stream_binds(self) -> Option<StreamBinds> {
        match self {
            Self::Udp => None,
            Self::Connections => Some(StreamBinds::all()),
            Self::ConnectionsAt(addrs) => Some(StreamBinds::at(addrs)),
        }
    }
}

/// The transport `endpoint` carries, as what is sent from it states.
pub fn transport_of(endpoint: &dyn UdpEndpoint) -> Transport {
    match endpoint.stream_counters() {
        Some(_) => Transport::Tcp,
        None => Transport::Udp,
    }
}

/// Adds a run to the census `SCENARIO_CARRIERS` names, one line each, which
/// tells how much of a replay left UDP.
fn note(carrier: &str) {
    let Some(census) = std::env::var_os("SCENARIO_CARRIERS") else { return };
    let mut census = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&census)
        .unwrap_or_else(|e| panic!("the census {census:?}: {e}"));
    census.write_all(format!("{carrier}\n").as_bytes()).expect("the census takes a line");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_leaves_udp_only_when_asked_and_free_to() {
        assert_eq!(Carrier::named("udp").unless(None), Carrier::Udp);
        assert_eq!(Carrier::named("tcp").unless(None), Carrier::Connections);
        assert_eq!(Carrier::named("tcp").unless(Some("a test of it")), Carrier::Udp);
    }

    #[test]
    fn a_network_that_faults_datagrams_or_is_declared_so_keeps_udp() {
        let net = || SimulatedSignalingNetwork::new(1);
        assert_eq!(net().needs_datagrams(), None);
        assert!(net()
            .with_send_fault(std::sync::Arc::new(|_, _| None))
            .needs_datagrams()
            .is_some());
        assert_eq!(net().datagrams_only("a reason").needs_datagrams(), Some("a reason"));
    }
}
