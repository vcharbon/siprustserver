//! What a stream listener accepts from a connection.

use std::time::Duration;

use crate::types::BindUdpOpts;

/// The bounds of each connection of one listener. A connection past one is
/// closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// The longest message, its head and body together, in bytes.
    pub max_message: usize,
    /// The longest time from a message's first byte to its last.
    pub message_within: Duration,
    /// The most bytes that wait to be written.
    pub max_unwritten: usize,
    /// The longest time one message may take to be written.
    pub write_within: Duration,
    /// The longest time to open a connection. What waits for it is lost past
    /// it.
    pub connect_within: Duration,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_message: 65_536,
            message_within: Duration::from_secs(5),
            max_unwritten: 262_144,
            write_within: Duration::from_secs(10),
            connect_within: Duration::from_millis(1_500),
        }
    }
}

/// Options of a stream listener.
#[derive(Clone)]
pub struct BindStreamOpts {
    /// The address, the inbound queue, the pre-ingress hook, the roles and the
    /// clock, as a UDP bind states them. Its socket buffers and `reuse_port`
    /// are not read. A pre-ingress reply goes on the connection the message
    /// came in on, whatever address it names.
    pub bind: BindUdpOpts,
    pub limits: StreamLimits,
}

impl BindStreamOpts {
    /// `bind` under the default limits.
    pub fn new(bind: BindUdpOpts) -> Self {
        Self { bind, limits: StreamLimits::default() }
    }

    pub fn with_limits(mut self, limits: StreamLimits) -> Self {
        self.limits = limits;
        self
    }
}
