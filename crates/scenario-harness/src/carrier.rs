//! What carries the SIP of a run: UDP, or connections when
//! `SCENARIO_TRANSPORT=tcp` replays the scenarios over them, TLS on them when
//! it is `tls`.

use std::io::Write;
use std::net::SocketAddr;

use sip_message::Transport;
use sip_net::UdpEndpoint;
use sip_net_testkit::{
    PeersByAddress, SecuringAt, SimulatedSignalingNetwork, SimulatedStreams, StreamBinds,
};

use crate::tls_mesh;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Carrier {
    Udp,
    Connections,
    /// Connections, each secured by TLS.
    Tls,
    /// Connections, each peer known by its address.
    KnownPeers,
    /// Connections at these addresses, each peer known by its address, and UDP
    /// elsewhere.
    KnownPeersAt(Vec<SocketAddr>),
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
            "tls" => Self::Tls,
            other => panic!("SCENARIO_TRANSPORT is udp, tcp or tls, not {other}"),
        }
    }

    /// The carrier the environment asks for, except that a run which needs
    /// datagrams keeps UDP, and one which needs peers nobody authenticates has
    /// connections without TLS; each says why.
    pub fn asked_over(net: &SimulatedSignalingNetwork) -> Self {
        Self::asked().short_of_tls(net.needs_unnamed_peers()).unless(net.needs_datagrams())
    }

    fn short_of_tls(self, needs_unnamed_peers: Option<&str>) -> Self {
        let (Self::Tls, Some(reason)) = (&self, needs_unnamed_peers) else { return self };
        eprintln!("[harness] this run has no TLS: {reason}");
        note(&format!("without TLS: {reason}"));
        Self::Connections
    }

    /// UDP, on a network the harness did not make: other sockets may be bound
    /// there, which reach UDP only.
    pub fn on_lent_network() -> Option<StreamBinds> {
        Self::asked().unless(Some("its caller lent the network"));
        None
    }

    fn unless(self, needs_datagrams: Option<&str>) -> Self {
        if self == Self::Udp {
            return self;
        }
        let Some(reason) = needs_datagrams else {
            note(if self == Self::Tls { "over TLS" } else { "over connections" });
            return self;
        };
        eprintln!("[harness] this run is kept on UDP: {reason}");
        note(&format!("kept on UDP: {reason}"));
        Self::Udp
    }

    /// The SIP endpoints of the run bound as listeners of `streams`.
    pub fn stream_binds(self, streams: &SimulatedStreams) -> Option<StreamBinds> {
        match self {
            Self::Udp => None,
            Self::Connections => Some(StreamBinds::all()),
            Self::Tls => Some(StreamBinds::all().secured(tls_mesh::securing(streams))),
            Self::KnownPeers => Some(StreamBinds::all().secured(by_address())),
            Self::KnownPeersAt(addrs) => Some(StreamBinds::at(addrs).secured(by_address())),
            Self::ConnectionsAt(addrs) => Some(StreamBinds::at(addrs)),
        }
    }
}

fn by_address() -> SecuringAt {
    SecuringAt::new(|_| std::sync::Arc::new(PeersByAddress))
}

/// The transport `endpoint` carries, as what is sent from it states.
pub fn transport_of(endpoint: &dyn UdpEndpoint) -> Transport {
    endpoint.transport()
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
        assert_eq!(Carrier::named("tls").unless(None), Carrier::Tls);
        assert_eq!(Carrier::named("tcp").unless(Some("a test of it")), Carrier::Udp);
        assert_eq!(Carrier::named("tls").unless(Some("a test of it")), Carrier::Udp);
        assert_eq!(Carrier::named("tls").short_of_tls(Some("a test")), Carrier::Connections);
        for kept in ["udp", "tcp", "tls"].map(Carrier::named) {
            assert_eq!(kept.clone().short_of_tls(None), kept);
        }
        assert_eq!(Carrier::named("udp").short_of_tls(Some("a test")), Carrier::Udp);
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
