//! Who may hold a connection of a secured listener (RFC 3261 §26.3.1): the seam
//! TLS is served through, with none of it here.
//!
//! A [`Securing`] turns the bytes of a new connection into a protected stream
//! and the identity of its peer, or refuses it. Until it has, the endpoint reads
//! no message from the connection, sends none on it, and finds it by no address.

use std::fmt;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_message::Transport;
use tokio::sync::watch;

use super::bytes::ByteStream;

/// The longest name of a peer, that of a domain (RFC 1035 §2.3.4).
const NAME_MAX: usize = 253;

/// The name a peer is known by: ASCII letters, digits, `.`, `-` and `_`, small
/// letters only, so it goes in a header, a log line or a metric as it is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerName(Arc<str>);

/// A text that names no peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a peer's name is 1 to 253 ASCII letters, digits, '.', '-' or '_'")]
pub struct BadPeerName;

impl PeerName {
    /// `text` as a peer's name, in small letters.
    pub fn new(text: &str) -> Result<Self, BadPeerName> {
        let sound = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        if text.is_empty() || text.len() > NAME_MAX || !text.bytes().all(sound) {
            return Err(BadPeerName);
        }
        Ok(Self(text.to_ascii_lowercase().into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name, held by whoever keeps it.
    pub fn shared(&self) -> Arc<str> {
        self.0.clone()
    }
}

impl fmt::Display for PeerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a peer's verified certificate states of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertificate {
    /// The configured authorities that vouch for it, one at least.
    pub authorities: Vec<Arc<str>>,
    /// The names of its subjectAltName: DNS names, and the hosts of its SIP
    /// URIs.
    pub names: Vec<String>,
    /// Its issuer, the DER of the distinguished name.
    pub issuer: Vec<u8>,
    pub serial: Vec<u8>,
    /// The SHA-256 of the certificate.
    pub fingerprint: [u8; 32],
}

/// The version of TLS a connection runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    V1_2,
    V1_3,
}

/// The two addresses of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    pub local: SocketAddr,
    pub peer: SocketAddr,
}

/// The authenticated peer of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub name: PeerName,
    /// `None` for a peer its address alone names.
    pub certificate: Option<PeerCertificate>,
    pub ends: Ends,
    pub version: TlsVersion,
}

impl PeerIdentity {
    /// The peer `name` of whom nothing else is told but `ends`: no certificate, and the
    /// version of TLS this side prefers.
    pub fn told(name: PeerName, ends: Ends) -> Self {
        Self { name, certificate: None, ends, version: TlsVersion::V1_3 }
    }
}

/// Resolves once a peer accepted before is accepted no more.
pub type Unfit = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// A connection whose peer is known.
pub struct Secured {
    /// An error it gives may hold the [`Insecure`] that says why the peer ends
    /// the connection: [`Insecure::RefusedByPeer`] where it refuses this side.
    pub stream: ByteStream,
    pub peer: PeerIdentity,
    /// The connection is cut as it resolves.
    pub unfit: Unfit,
}

/// Why a connection was not secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Insecure {
    /// Too many connections were being secured, in all or of addresses nobody knows:
    /// closed unread. Or too many of its authority's were being judged, or of all.
    Crowded,
    /// Past [`secured_within`](super::StreamLimits::secured_within).
    Slow,
    /// The network lost it, or the peer closed it.
    Broken,
    /// The peer speaks no TLS this side accepts.
    Protocol,
    /// The peer asked for a server this is not.
    ServerName,
    /// The peer showed no certificate.
    NoCertificate,
    /// No configured authority vouches for the certificate, or it is malformed
    /// or not for this use.
    Untrusted,
    /// The peer showed more certificates than are searched.
    ChainTooLong,
    /// The certificate is outside its dates.
    Dates,
    Revoked,
    /// No revocation list covers the certificate, or the one that does is out of
    /// date.
    RevocationUnknown,
    /// The certificate is sound and names no peer accepted here.
    Unnamed,
    /// The peer did not prove that it holds the certificate's key.
    KeyNotProven,
    /// The other side refused this one.
    RefusedByPeer,
    /// A fault of this side.
    Fault,
}

impl Insecure {
    /// Every reason, in counter order.
    pub const ALL: [Insecure; 15] = [
        Insecure::Crowded,
        Insecure::Slow,
        Insecure::Broken,
        Insecure::Protocol,
        Insecure::ServerName,
        Insecure::NoCertificate,
        Insecure::Untrusted,
        Insecure::ChainTooLong,
        Insecure::Dates,
        Insecure::Revoked,
        Insecure::RevocationUnknown,
        Insecure::Unnamed,
        Insecure::KeyNotProven,
        Insecure::RefusedByPeer,
        Insecure::Fault,
    ];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            Insecure::Crowded => "crowded",
            Insecure::Slow => "slow",
            Insecure::Broken => "broken",
            Insecure::Protocol => "protocol",
            Insecure::ServerName => "server_name",
            Insecure::NoCertificate => "no_certificate",
            Insecure::Untrusted => "untrusted",
            Insecure::ChainTooLong => "chain_too_long",
            Insecure::Dates => "dates",
            Insecure::Revoked => "revoked",
            Insecure::RevocationUnknown => "revocation_unknown",
            Insecure::Unnamed => "unnamed",
            Insecure::KeyNotProven => "key_not_proven",
            Insecure::RefusedByPeer => "refused_by_peer",
            Insecure::Fault => "fault",
        }
    }
}

impl std::fmt::Display for Insecure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

impl std::error::Error for Insecure {}

/// How a listener secures its connections. The endpoint bounds the time and the
/// number of what runs here.
#[async_trait]
pub trait Securing: Send + Sync {
    /// Secures `stream`, a connection a peer opened.
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure>;

    /// Secures `stream`, a connection opened to `ends.peer` for `to`, one of those
    /// [`expected`](Self::expected) there. The peer it answers is `to`.
    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure>;

    /// What a Via states of these connections. TCP is for one that names peers and
    /// secures nothing, on a network its host trusts.
    fn transport(&self) -> Transport {
        Transport::Tls
    }

    /// The peers that listen at `address`, each once: a connection is opened there
    /// for these alone. Where there are several the address tells none of them.
    fn expected(&self, address: SocketAddr) -> Vec<PeerName>;

    /// The peer `address` tells by itself: the only one expected there.
    fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        <[PeerName; 1]>::try_from(self.expected(address)).ok().map(|[name]| name)
    }

    /// The addresses this side connects to `peer` at, the first to try first. None
    /// for a peer that only connects here.
    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        let _ = peer;
        Vec::new()
    }

    /// Whether a peer is known to come from `address`, or to be there. It proves
    /// nothing: some places among the connections being secured are kept for such an
    /// address, so that strangers do not keep its peer out. Asked as each connection
    /// comes: it must be quick and must not block.
    fn knows(&self, address: IpAddr) -> bool {
        let _ = address;
        false
    }

    /// How long after 1970 the first of the certificates this side shows now ends.
    /// `None` where it shows none.
    fn own_ends_at(&self) -> Option<Duration> {
        None
    }

    /// The peers a connection is kept open to, whatever there is to send, told again
    /// as they change. `None` where that is never asked.
    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        None
    }
}

/// A peer's name as one endpoint numbers it, equal for equal names. Its key is
/// drawn per endpoint, so nobody outside can seek two names of one number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct PeerKey(u64);

/// What draws a [`PeerKey`].
#[derive(Debug, Default)]
pub(crate) struct PeerKeys(std::hash::RandomState);

impl PeerKeys {
    pub fn of(&self, name: &PeerName) -> PeerKey {
        PeerKey(self.0.hash_one(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_name_goes_in_a_header_a_log_or_a_label_as_it_is() {
        let name = PeerName::new("Box42.Remotebox.example").expect("a name");
        assert_eq!(name.as_str(), "box42.remotebox.example");
        let long = "a".repeat(NAME_MAX);
        assert!(PeerName::new(&long).is_ok());
        for bad in
            ["", "a b", "a\r\nVia: x", "a\0b", "a;b", "a@b", "*.example", "é.example", "a\"", "a,b"]
        {
            assert_eq!(PeerName::new(bad), Err(BadPeerName), "{bad:?}");
        }
        assert_eq!(PeerName::new(&format!("{long}a")), Err(BadPeerName));
    }

    #[test]
    fn each_refusal_has_a_label_and_a_place_of_its_own() {
        let labels: std::collections::HashSet<_> = Insecure::ALL.map(Insecure::label).into();
        assert_eq!(labels.len(), Insecure::ALL.len());
        for (place, reason) in Insecure::ALL.into_iter().enumerate() {
            assert_eq!(reason as usize, place, "{reason:?}");
        }
    }
}
