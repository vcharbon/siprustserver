//! What the new-call consult is handed beside its request: the call's pin and
//! the transport source of its caller's INVITE, both read from the call's
//! record, so the first consult and a re-ask on any node are handed the same.

use std::net::SocketAddr;

use call::Call;

use crate::config_generation::{pinned, ConfigGenerationId};

/// Where a new call came from, as the router knows it beside the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewCallOrigin {
    /// The config generation the call pinned (ADR-0073), `None` for a call
    /// that pins none.
    pub generation: Option<ConfigGenerationId>,
    /// The address the caller's INVITE arrived from, as the transport
    /// observed it (behind a front proxy, the proxy's), an IPv4-mapped IPv6
    /// address stated as its IPv4 address. Never a value the sender wrote: no
    /// Via, Contact or header is read. `None` only for a record whose a-leg
    /// source is no IP address, which no call this stack builds holds.
    pub source: Option<SocketAddr>,
}

impl NewCallOrigin {
    /// The origin `call`'s record states: its pin and its a-leg's source.
    pub fn of(call: &Call) -> Self {
        let source = &call.a_leg.source;
        let source = sip_message::ip_literal::ip_socket_addr(&source.address, source.port);
        Self { generation: pinned(call), source }
    }
}

#[cfg(test)]
#[path = "new_call_origin_tests.rs"]
mod tests;
