//! The connection an endpoint answers a request on (RFC 3261 §18.2.2): the one it came on,
//! where that is not one to the sent-by of its Via.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use sip_message::{SipMessage, SipRequest};
use sip_net::ConnectionId;

use super::Absorption;
use crate::agent::addressing::{top_via_addr, top_via_branch};

/// The connection of each such request, by the branch of its Via.
#[derive(Default)]
pub(super) struct Connections(Mutex<HashMap<String, ConnectionId>>);

impl Absorption {
    /// `req` came on `connection`, whose other end is at `src`.
    pub(crate) fn came_on(&self, req: &SipRequest, connection: ConnectionId, src: SocketAddr) {
        if top_via_addr(req) == Some(src) {
            return;
        }
        if let Some(branch) = top_via_branch(req) {
            self.connections.0.lock().unwrap().insert(branch, connection);
        }
    }

    /// The connection `wire` leaves on, where it answers a request noted.
    pub(crate) fn answered_on(&self, wire: &[u8]) -> Option<ConnectionId> {
        if self.connections.0.lock().unwrap().is_empty() || !wire.starts_with(b"SIP/2.0 ") {
            return None;
        }
        let SipMessage::Response(resp) = self.read(wire).ok()? else { return None };
        self.connections.0.lock().unwrap().get(resp.top_via().branch()?).copied()
    }
}
