//! What a stream listener accepts from a connection.

use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::dials::DialLimits;
use super::door::DoorLimits;
use super::rate::Rate;
use super::secure::Securing;
use super::zone::TrustZoneOf;
use crate::traffic::Traffic;
use crate::types::BindUdpOpts;

/// The bounds of each connection of one listener. A connection past one is
/// closed, but for the two on what waits to be taken: past those it is not read
/// until its messages are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// The longest message, its head and body together, in bytes.
    pub max_message: usize,
    /// The longest time from a message's first byte to its last.
    pub message_within: Duration,
    /// The most messages of one connection, or of all those of one authenticated peer,
    /// that wait to be taken, or whose consumer keeps their place
    /// ([`QueuePlace`](super::QueuePlace)).
    pub max_queued: usize,
    /// The most bytes of them. A longer message enters when none waits.
    pub max_queued_bytes: usize,
    /// The messages of one connection, or of all those of one authenticated peer, that
    /// the pre-ingress hook may answer or drop. Past it, such a connection is not read
    /// until the next is due: to refuse a flood costs this side a bounded time.
    pub refused: Rate,
    /// The longest time a connection goes unread. `Duration::MAX` never closes
    /// it.
    pub unread_within: Duration,
    /// The most bytes that wait to be written.
    pub max_unwritten: usize,
    /// The longest time one message may take to be written.
    pub write_within: Duration,
    /// The longest time to open a connection. What waits for it is lost past
    /// it.
    pub connect_within: Duration,
    /// The longest time a secured listener takes to know a peer, from the accept
    /// of its connection, or from the start of the dial.
    pub secured_within: Duration,
    /// The most accepted connections being secured. The next is closed unread.
    pub max_securing: usize,
    /// The most of them that come from an address the
    /// [`Securing`](Securing::knows) does not know: the rest is kept for the others.
    /// Past it, the next takes the place of the oldest from the address that has the
    /// most of them, and is closed where that is its own. Where the known ones hold more
    /// than the rest, one of the address that has several makes way likewise.
    pub max_securing_unknown: usize,
    /// The most dialled connections being secured. The next fails at once.
    pub max_securing_dialled: usize,
    /// The longest time an accepted connection whose peer nobody authenticates takes
    /// to send its first message. An authenticated peer may be silent.
    pub first_message_within: Duration,
    /// The longest time such a connection, or one dialled to nobody authenticated,
    /// carries nothing either way.
    pub idle_within: Duration,
    /// The longest wait before a connection kept open that ended is opened again, the
    /// first time: each failure in a row doubles it, to
    /// [`reopened_at_most`](Self::reopened_at_most).
    pub reopened_within: Duration,
    /// The longest that wait gets.
    pub reopened_at_most: Duration,
    /// The longest wait before a connection kept open that nobody answered is tried again:
    /// a machine led its address late has the connection by then.
    pub redialled_within: Duration,
    /// How many connections peers may open.
    pub door: DoorLimits,
    /// How many this side may.
    pub dials: DialLimits,
}

impl StreamLimits {
    pub const DEFAULT: Self = Self {
        max_message: 65_536,
        message_within: Duration::from_secs(5),
        max_queued: 32,
        max_queued_bytes: 262_144,
        refused: Rate { per_second: 1_000, burst: 1_000 },
        unread_within: Duration::from_secs(8),
        max_unwritten: 262_144,
        write_within: Duration::from_secs(10),
        connect_within: Duration::from_millis(1_500),
        secured_within: Duration::from_secs(5),
        max_securing: 256,
        max_securing_unknown: 192,
        max_securing_dialled: 256,
        first_message_within: Duration::from_secs(32),
        idle_within: Duration::from_secs(600),
        reopened_within: Duration::from_secs(1),
        reopened_at_most: Duration::from_secs(60),
        redialled_within: Duration::from_secs(5),
        door: DoorLimits::DEFAULT,
        dials: DialLimits::DEFAULT,
    };
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Past any deadline a connection has.
const A_YEAR: Duration = Duration::from_secs(365 * 24 * 3_600);

impl StreamLimits {
    /// `Err` says which limit would serve no connection.
    pub fn validate(&self) -> Result<(), String> {
        let counts = [
            ("max_message", self.max_message),
            ("max_queued", self.max_queued),
            ("max_queued_bytes", self.max_queued_bytes),
            ("max_unwritten", self.max_unwritten),
            ("max_securing", self.max_securing),
            ("max_securing_unknown", self.max_securing_unknown),
            ("max_securing_dialled", self.max_securing_dialled),
        ];
        let times = [
            ("message_within", self.message_within),
            ("unread_within", self.unread_within),
            ("write_within", self.write_within),
            ("connect_within", self.connect_within),
            ("secured_within", self.secured_within),
            ("first_message_within", self.first_message_within),
            ("idle_within", self.idle_within),
            ("reopened_within", self.reopened_within),
            ("reopened_at_most", self.reopened_at_most),
            ("redialled_within", self.redialled_within),
        ];
        let none = counts.into_iter().filter(|(_, most)| *most == 0).map(|(name, _)| name);
        let never = times.into_iter().filter(|(_, most)| most.is_zero()).map(|(name, _)| name);
        let refused = self.refused.is_none().then_some("refused");
        let closed = self.door.closed_by().into_iter().chain(self.dials.closed_by());
        let closed = closed.chain(refused);
        if let Some(name) = none.chain(never).chain(closed).next() {
            return Err(format!("{name} is 0: no connection would be served"));
        }
        if self.max_securing_unknown > self.max_securing {
            return Err(
                "max_securing_unknown is past max_securing: no place would be kept for the \
                        addresses that are known"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// When a connection accepted or dialled now is to be secured by.
    pub(super) fn secured_by(&self) -> Instant {
        from_now(self.secured_within)
    }
}

/// `max` places, as many as a semaphore holds at most.
pub(super) fn places(max: usize) -> Semaphore {
    #[expect(clippy::disallowed_methods, reason = "clamped to MAX_PERMITS")]
    Semaphore::new(max.min(Semaphore::MAX_PERMITS))
}

/// The instant `within` from now, or a year from now where there is none so far.
pub(super) fn from_now(within: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(within).or_else(|| now.checked_add(A_YEAR)).unwrap_or(now)
}

/// Options of a stream listener.
#[derive(Clone)]
pub struct BindStreamOpts {
    /// The address, the pre-ingress hook, the roles and the clock, as a UDP bind
    /// states them. `queue_max` bounds the messages that wait, all connections
    /// together. The socket buffers and `reuse_port` are not read. A pre-ingress
    /// reply goes on the connection the message came in on, whatever address it
    /// names; `AcceptAhead` is `Accept`.
    pub bind: BindUdpOpts,
    pub limits: StreamLimits,
    /// How its connections are secured; `None` serves plain TCP.
    pub securing: Option<Arc<dyn Securing>>,
    /// Which addresses the host trusts alike, asked of each connection, whichever side
    /// opened it. Read where connections are plain: elsewhere a peer proves who it is.
    /// `None` tells none apart.
    pub zone_of: Option<TrustZoneOf>,
    /// The runtime connections are secured on, with its timers on, so that a
    /// flood of them leaves the listener's own its time. `None`: the listener's.
    pub securing_on: Option<Handle>,
    /// Where its connections are counted by peer: the one of the node.
    pub traffic: Arc<Traffic>,
}

impl BindStreamOpts {
    /// `bind` under the default limits, its connections plain.
    pub fn new(bind: BindUdpOpts) -> Self {
        Self {
            bind,
            limits: StreamLimits::default(),
            securing: None,
            zone_of: None,
            securing_on: None,
            traffic: Arc::default(),
        }
    }

    /// Every connection secured by `securing`.
    pub fn secured_by(mut self, securing: Arc<dyn Securing>) -> Self {
        self.securing = Some(securing);
        self
    }

    /// Its plain connections told apart by the zones `zone_of` gives.
    pub fn zoned_by(mut self, zone_of: TrustZoneOf) -> Self {
        self.zone_of = Some(zone_of);
        self
    }

    pub fn counted_in(mut self, traffic: Arc<Traffic>) -> Self {
        self.traffic = traffic;
        self
    }

    pub fn with_limits(mut self, limits: StreamLimits) -> Self {
        self.limits = limits;
        self
    }
}
