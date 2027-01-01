//! The log of the messages dropped unanswered because they do not read.

use std::net::SocketAddr;
use std::sync::Arc;

use observe::{WaveReport, WaveSet};
use sip_message::{SipParseError, Transport};

/// The one key of [`UnreadWaves::rest`].
const REST: &str = "rest";

/// The bursts of such messages, one per IP address and transport: each warns
/// once as it starts, then every few seconds while it lasts and as it ends, so
/// a flood from one address costs as many lines as one message does.
pub(super) struct UnreadWaves {
    /// At most [`observe::MAX_KEYS`] bursts told apart at a time.
    told_apart: Arc<WaveSet<Unread>>,
    /// The messages of every further burst, as one.
    rest: Arc<WaveSet<Unread>>,
}

/// The latest message of a burst.
#[derive(Clone)]
struct Unread {
    peer: SocketAddr,
    transport: Transport,
    /// The rule it broke, every value the peer chose left out
    /// ([`SipParseError::reason_key`]).
    reason: String,
}

impl UnreadWaves {
    pub(super) fn new() -> Self {
        let told_apart = WaveSet::with_payload(|_: &str, r: &WaveReport, latest: &Unread| {
            tracing::warn!(
                node = observe::node(),
                peer = %latest.peer,
                transport = %latest.transport,
                reason = %latest.reason,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "message dropped unanswered: it does not read"
            );
        });
        let rest = WaveSet::with_payload(|_: &str, r: &WaveReport, latest: &Unread| {
            tracing::warn!(
                node = observe::node(),
                latest_peer = %latest.peer,
                latest_transport = %latest.transport,
                latest_reason = %latest.reason,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "message dropped unanswered: it does not read, of a peer past those told apart"
            );
        });
        Self { told_apart, rest }
    }

    /// A message `peer` sent over `transport` was dropped for `error`.
    pub(super) fn dropped(&self, peer: SocketAddr, transport: Transport, error: &SipParseError) {
        let burst = format!("{transport} {}", peer.ip());
        let unread = Unread { peer, transport, reason: error.reason_key() };
        if !self.told_apart.record_with(&burst, "dropped", 1, unread.clone()) {
            self.rest.record_with(REST, "dropped", 1, unread);
        }
    }
}
