//! An echo peer ([`NetFaults::echo_rate`](crate::NetFaults)): an endpoint
//! that answers each reaction to its message with that message again, after
//! its pace, as the echo party of a harness does ([`EchoPolicy`]).

use std::time::Duration;

use scenario_harness::echo::{EchoPolicy, Verdict};
use sip_message::sniff::Identity;
use tokio::time::Instant;

use super::resender::Sent;

/// An echo peer's pace and the messages it keeps.
pub(super) struct Echo {
    pub(super) pace: Duration,
    policy: EchoPolicy<Sent>,
}

impl Echo {
    pub(super) fn new(pace: Duration) -> Self {
        Self { pace, policy: EchoPolicy::default() }
    }

    /// Keep `sent`, a datagram of identity `id`, if a reaction to it is echoed.
    pub(super) fn on_outbound(&mut self, id: &Identity<'_>, sent: &Sent) {
        self.policy.on_outbound(id, Instant::now(), || sent.clone());
    }

    /// The echo the inbound datagram of identity `id` draws now.
    pub(super) fn on_inbound(&mut self, id: &Identity<'_>) -> Verdict<Sent> {
        self.policy.on_inbound(id, Instant::now(), self.pace)
    }
}
