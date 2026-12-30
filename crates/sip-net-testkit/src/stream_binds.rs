//! Which binds of a recorded network are stream listeners.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use sip_net::stream::{Securing, TrustZoneOf};
use sip_net::{BindStreamOpts, BindUdpOpts, StreamLimits};

type SecuringOf = dyn Fn(SocketAddr) -> Arc<dyn Securing> + Send + Sync;

/// What secures the connections of the listener at each address.
#[derive(Clone)]
pub struct SecuringAt(Arc<SecuringOf>);

impl SecuringAt {
    pub fn new(of: impl Fn(SocketAddr) -> Arc<dyn Securing> + Send + Sync + 'static) -> Self {
        Self(Arc::new(of))
    }
}

impl fmt::Debug for SecuringAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecuringAt")
    }
}

/// What reads an address for its zone.
#[derive(Clone)]
pub struct Zoning(TrustZoneOf);

impl fmt::Debug for Zoning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zoning")
    }
}

/// Which SIP binds are stream listeners, and their limits.
#[derive(Debug, Clone)]
pub struct StreamBinds {
    pub limits: StreamLimits,
    /// Secures their connections; plain where `None`.
    pub securing: Option<SecuringAt>,
    /// Tells the zones of their peers apart, where they are plain.
    pub zoning: Option<Zoning>,
    /// The addresses bound so; every one where `None`.
    pub only: Option<HashSet<SocketAddr>>,
}

impl StreamBinds {
    /// Every SIP bind, under the default limits.
    pub fn all() -> Self {
        Self { limits: StreamLimits::default(), securing: None, zoning: None, only: None }
    }

    /// The SIP binds at `addrs`, under the default limits.
    pub fn at(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self { only: Some(addrs.into_iter().collect()), ..Self::all() }
    }

    /// These binds, their connections secured.
    pub fn secured(self, securing: SecuringAt) -> Self {
        Self { securing: Some(securing), ..self }
    }

    /// These binds, the peers of plain connections told apart by `zone_of`.
    pub fn zoned_by(self, zone_of: TrustZoneOf) -> Self {
        Self { zoning: Some(Zoning(zone_of)), ..self }
    }

    /// How a SIP bind of `opts` is a stream listener; `None` where it is none.
    pub(crate) fn opts_for(&self, opts: &BindUdpOpts) -> Option<BindStreamOpts> {
        let addr = opts.addr;
        let bound = self.only.as_ref().is_none_or(|only| only.contains(&addr));
        let zone_of = self.zoning.as_ref().map(|zoning| zoning.0.clone());
        let opts = bound.then(|| BindStreamOpts::new(opts.clone()).with_limits(self.limits))?;
        let opts = BindStreamOpts { zone_of, ..opts };
        Some(match &self.securing {
            Some(securing) => opts.secured_by((securing.0)(addr)),
            None => opts,
        })
    }
}
