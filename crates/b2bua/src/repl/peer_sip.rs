//! [`PeerSip`] — where a peer worker takes SIP: the address a backup that
//! hears the peer relays a routed datagram of the peer's call to
//! ([`crate::relay`]).

use std::net::SocketAddr;
use std::sync::Arc;

/// A lookup of a peer's SIP address by its ordinal.
pub type SipLookup = Arc<dyn Fn(&str) -> Option<SocketAddr> + Send + Sync>;

/// Where a peer worker takes SIP.
#[derive(Clone, Default)]
pub enum PeerSip {
    /// Not known: nothing is relayed.
    #[default]
    Unknown,
    /// The host of the peer's Backup flow stream, on this port: a cluster
    /// whose workers all take SIP on one port.
    StreamHostAt(u16),
    /// What the lookup names for the peer's ordinal: a static pool, a test
    /// fabric.
    Lookup(SipLookup),
}

impl PeerSip {
    /// The SIP address of `peer`, whose Backup flow stream last reached it at
    /// `stream_addr`.
    pub fn of(&self, peer: &str, stream_addr: Option<SocketAddr>) -> Option<SocketAddr> {
        match self {
            Self::Unknown => None,
            Self::StreamHostAt(port) => stream_addr.map(|at| SocketAddr::new(at.ip(), *port)),
            Self::Lookup(lookup) => lookup(peer),
        }
    }
}

impl std::fmt::Debug for PeerSip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("Unknown"),
            Self::StreamHostAt(port) => write!(f, "StreamHostAt({port})"),
            Self::Lookup(_) => f.write_str("Lookup"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_cluster_on_one_port_is_reached_at_the_streams_host() {
        let sip = PeerSip::StreamHostAt(5060);
        assert_eq!(sip.of("w1", Some(at("10.0.0.7:7001"))), Some(at("10.0.0.7:5060")));
        assert_eq!(sip.of("w1", None), None, "no stream reached it yet");
    }

    #[test]
    fn a_lookup_names_the_address_and_unknown_names_none() {
        let sip = PeerSip::Lookup(Arc::new(|peer| (peer == "w1").then(|| at("192.0.2.1:5092"))));
        assert_eq!(sip.of("w1", Some(at("10.0.0.7:7001"))), Some(at("192.0.2.1:5092")));
        assert_eq!(sip.of("w2", None), None);
        assert_eq!(PeerSip::Unknown.of("w1", Some(at("10.0.0.7:7001"))), None);
    }
}
