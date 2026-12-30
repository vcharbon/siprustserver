//! The trust zones of peers over plain TCP, where nobody proves a name: what tells a peer
//! from another is the address it connects from, and the host says which addresses it
//! trusts alike.

use std::fmt;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use super::secure::{BadPeerName, PeerName};

/// A trust zone, named as a [`PeerName`] is: a call is with the zone of its peer, and what
/// comes from another zone is of no call of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustZone(PeerName);

impl TrustZone {
    /// `text` as a zone's name, in small letters.
    pub fn new(text: &str) -> Result<Self, BadPeerName> {
        PeerName::new(text).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The name, held by whoever keeps it.
    pub fn shared(&self) -> Arc<str> {
        self.0.shared()
    }
}

impl fmt::Display for TrustZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The host's own reading of an address: every one has a zone. It is asked once for each
/// connection, on the task that serves it, so it answers from memory. The nodes of one
/// deployment read an address alike.
pub type TrustZoneOf = Arc<dyn Fn(IpAddr) -> TrustZone + Send + Sync>;

/// The host's reading of an address failed: who is there is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unplaced;

/// The zone of `address` by `zone_of`; `None` where the host tells none apart.
pub(super) fn zone_at(
    zone_of: Option<&TrustZoneOf>,
    address: IpAddr,
) -> Result<Option<TrustZone>, Unplaced> {
    let Some(zone_of) = zone_of else { return Ok(None) };
    let zone = catch_unwind(AssertUnwindSafe(|| zone_of(address.to_canonical())));
    zone.map(Some).map_err(|_| Unplaced)
}
