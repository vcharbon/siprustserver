//! The log of the messages dropped unanswered because they do not read.

use std::net::SocketAddr;
use std::sync::Arc;

use observe::{WaveReport, WaveSet};
use sip_message::{SipParseError, Transport};

/// The bursts of such messages, one per IP address and transport: each warns
/// once as it starts, then every few seconds while it lasts and as it ends, so
/// a flood costs as many lines as one message does. At most
/// [`observe::MAX_KEYS`] bursts are told at a time.
pub(super) struct UnreadWaves {
    waves: Arc<WaveSet<Unread>>,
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
        let waves = WaveSet::with_payload(|_: &str, r: &WaveReport, latest: &Unread| {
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
        Self { waves }
    }

    /// A message `peer` sent over `transport` was dropped for `error`.
    pub(super) fn dropped(&self, peer: SocketAddr, transport: Transport, error: &SipParseError) {
        let burst = format!("{transport} {}", peer.ip());
        self.waves.record_with(
            &burst,
            "dropped",
            1,
            Unread { peer, transport, reason: error.reason_key() },
        );
    }
}
