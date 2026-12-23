//! Which binds of a recorded network are stream listeners.

use std::collections::HashSet;
use std::net::SocketAddr;

use sip_net::StreamLimits;

/// Which SIP binds are stream listeners, and their limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBinds {
    pub limits: StreamLimits,
    /// The addresses bound so; every one where `None`.
    pub only: Option<HashSet<SocketAddr>>,
}

impl StreamBinds {
    /// Every SIP bind, under the default limits.
    pub fn all() -> Self {
        Self { limits: StreamLimits::default(), only: None }
    }

    /// The SIP binds at `addrs`, under the default limits.
    pub fn at(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self { only: Some(addrs.into_iter().collect()), ..Self::all() }
    }

    pub(crate) fn limits_at(&self, addr: SocketAddr) -> Option<StreamLimits> {
        let bound = self.only.as_ref().is_none_or(|only| only.contains(&addr));
        bound.then_some(self.limits)
    }
}
