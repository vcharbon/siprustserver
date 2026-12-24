//! The bounds of the event-queue gate: when a worker whose inbound work is
//! backed up, in its transaction event queue or in the inbound UDP queue
//! ahead of it, refuses new calls, on its OPTIONS answer and at its admission
//! ladder, and when it accepts them again (ADR-0050 §9).

/// Refuse at the event queue's refusal depth at once, or once the delay (the
/// larger of the age of the event queue's oldest waiting event and the wait
/// of the inbound UDP queue's oldest datagram) has stayed at or past the
/// refusal delay for the refusal interval; accept again once depth and delay
/// have both stayed at or below their accept bounds for `accept_hold_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventQueueGateConfig {
    /// Queued events at which the worker refuses new calls.
    pub refuse_depth: usize,
    /// Queued events at or below which the worker may accept again.
    pub accept_depth: usize,
    /// The queue's delay, ms, at or past which the worker refuses new calls
    /// once it has persisted for `refuse_interval_ms`.
    pub refuse_delay_ms: u64,
    /// How long, ms, the delay stays at or past `refuse_delay_ms` before the
    /// worker refuses.
    pub refuse_interval_ms: u64,
    /// The queue's delay, ms, at or below which the worker may accept again.
    pub accept_delay_ms: u64,
    /// How long, ms, both accept bounds hold before the worker accepts again.
    pub accept_hold_ms: u64,
    /// Queued events raised by the messages of connections, all together, at
    /// which none is read (ADR-0085 §5). `None`: half of `refuse_depth`.
    pub connection_depth: Option<usize>,
    /// Those at which the new calls of connections are refused. `None`: three
    /// quarters of the depth at which none is read.
    pub connection_refuse_depth: Option<usize>,
}

impl Default for EventQueueGateConfig {
    fn default() -> Self {
        Self {
            refuse_depth: 512,
            accept_depth: 64,
            refuse_delay_ms: 300,
            refuse_interval_ms: 150,
            accept_delay_ms: 50,
            accept_hold_ms: 3_000,
            connection_depth: None,
            connection_refuse_depth: None,
        }
    }
}

/// The bound of the worker's transaction event queue, which the refusal
/// depth cannot exceed.
pub const EVENT_QUEUE_CAPACITY: usize = 4096;

/// One of the gate's bounds, as [`GateViolation`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateBound {
    RefuseDepth,
    AcceptDepth,
    RefuseDelay,
    RefuseInterval,
    AcceptDelay,
    AcceptHold,
    ConnectionDepth,
    ConnectionRefuseDepth,
}

impl GateBound {
    /// The field's name.
    pub const fn name(self) -> &'static str {
        match self {
            GateBound::RefuseDepth => "refuse_depth",
            GateBound::AcceptDepth => "accept_depth",
            GateBound::RefuseDelay => "refuse_delay_ms",
            GateBound::RefuseInterval => "refuse_interval_ms",
            GateBound::AcceptDelay => "accept_delay_ms",
            GateBound::AcceptHold => "accept_hold_ms",
            GateBound::ConnectionDepth => "connection_depth",
            GateBound::ConnectionRefuseDepth => "connection_refuse_depth",
        }
    }

    /// The runner variable that states it.
    pub const fn env(self) -> &'static str {
        match self {
            GateBound::RefuseDepth => "B2BUA_EVENT_QUEUE_REFUSE_DEPTH",
            GateBound::AcceptDepth => "B2BUA_EVENT_QUEUE_ACCEPT_DEPTH",
            GateBound::RefuseDelay => "B2BUA_EVENT_QUEUE_REFUSE_DELAY_MS",
            GateBound::RefuseInterval => "B2BUA_EVENT_QUEUE_REFUSE_INTERVAL_MS",
            GateBound::AcceptDelay => "B2BUA_EVENT_QUEUE_ACCEPT_DELAY_MS",
            GateBound::AcceptHold => "B2BUA_EVENT_QUEUE_ACCEPT_HOLD_MS",
            GateBound::ConnectionDepth => "B2BUA_EVENT_QUEUE_CONNECTION_DEPTH",
            GateBound::ConnectionRefuseDepth => "B2BUA_EVENT_QUEUE_CONNECTION_REFUSE_DEPTH",
        }
    }
}

/// Why a set of bounds cannot run the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateViolation {
    /// A bound is zero.
    Zero(GateBound),
    /// `low` is not below `high`.
    NotBelow { low: GateBound, high: GateBound, why: &'static str },
    /// The refusal depth exceeds [`EVENT_QUEUE_CAPACITY`].
    PastTheQueue,
}

impl EventQueueGateConfig {
    /// The age of the oldest waiting event that trips the gate at a single
    /// reading: the refusal delay and the refusal interval together. A shorter
    /// wait, a slow turn or a throttle gap, trips nothing.
    pub fn refuse_at_age(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.refuse_delay_ms.saturating_add(self.refuse_interval_ms),
        )
    }

    /// The depth at which no connection is read.
    pub fn connection_depth(&self) -> usize {
        self.connection_depth.unwrap_or(self.refuse_depth / 2).max(1)
    }

    /// The depth at which the new calls of connections are refused.
    pub fn connection_refuse_depth(&self) -> usize {
        let depth = self.connection_depth();
        self.connection_refuse_depth.unwrap_or(depth.saturating_sub(depth / 4)).max(1)
    }

    /// The relations the gate needs: every bound positive, each accept bound
    /// below its refusal bound, the refusal depth within the queue's bound,
    /// the refusal interval below the hold, else a refusal would end
    /// before a delay that persists could trip it again, and the bounds of
    /// connections, where stated, below the one each acts ahead of.
    pub fn validate(&self) -> Result<(), GateViolation> {
        let as_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let bounds = [
            (GateBound::RefuseDepth, as_u64(self.refuse_depth)),
            (GateBound::AcceptDepth, as_u64(self.accept_depth)),
            (GateBound::RefuseDelay, self.refuse_delay_ms),
            (GateBound::RefuseInterval, self.refuse_interval_ms),
            (GateBound::AcceptDelay, self.accept_delay_ms),
            (GateBound::AcceptHold, self.accept_hold_ms),
            (GateBound::ConnectionDepth, self.connection_depth.map_or(1, as_u64)),
            (GateBound::ConnectionRefuseDepth, self.connection_refuse_depth.map_or(1, as_u64)),
        ];
        if let Some((bound, _)) = bounds.iter().find(|(_, v)| *v == 0) {
            return Err(GateViolation::Zero(*bound));
        }
        let never_accepts = "the gate would never accept";
        let below = [
            (GateBound::AcceptDepth, GateBound::RefuseDepth, never_accepts),
            (GateBound::AcceptDelay, GateBound::RefuseDelay, never_accepts),
            (
                GateBound::RefuseInterval,
                GateBound::AcceptHold,
                "a refusal would end before a delay that persists could trip it again",
            ),
        ];
        let value = |b: GateBound| bounds.iter().find(|(k, _)| *k == b).map_or(0, |(_, v)| *v);
        if let Some((low, high, why)) = below.into_iter().find(|(l, h, _)| value(*l) >= value(*h)) {
            return Err(GateViolation::NotBelow { low, high, why });
        }
        if self.refuse_depth > EVENT_QUEUE_CAPACITY {
            return Err(GateViolation::PastTheQueue);
        }
        if self.connection_depth.is_some_and(|depth| depth >= self.refuse_depth) {
            return Err(GateViolation::NotBelow {
                low: GateBound::ConnectionDepth,
                high: GateBound::RefuseDepth,
                why: "connections alone would have every caller refused",
            });
        }
        if self.connection_refuse_depth.is_some_and(|depth| depth >= self.connection_depth()) {
            return Err(GateViolation::NotBelow {
                low: GateBound::ConnectionRefuseDepth,
                high: GateBound::ConnectionDepth,
                why: "connections would stop being read before a new call is refused",
            });
        }
        Ok(())
    }
}
