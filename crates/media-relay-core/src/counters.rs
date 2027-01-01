//! What a relay counts: per side and direction, packets and bytes, and the
//! datagrams it drops, by reason.

/// Packets and bytes of one direction. Both saturate at `u64::MAX`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flow {
    pub packets: u64,
    pub bytes: u64,
}

impl Flow {
    pub(crate) fn add(&mut self, len: usize) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    }
}

/// The counters of one side. `received` is what its far party sent to its
/// ports and the relay took; `sent` is what the relay decided to send from its
/// ports to its far party, whether or not the network took it. A drop is
/// counted on the side the datagram arrived on: one the port does not take is
/// in no flow, one with no destination or withheld is in that side's
/// `received` and in no `sent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SideCounters {
    pub received: Flow,
    pub sent: Flow,
    /// Datagrams from a foreign source
    /// ([`StrictSource`](crate::DropReason::StrictSource)).
    pub dropped_strict_source: u64,
    /// Datagrams that arrived before the side's far address was stated.
    pub dropped_not_stated: u64,
    /// Datagrams taken from the far party with nowhere to go: the other side
    /// is not allocated, or states no address of the datagram's component.
    /// None of them is activity.
    pub dropped_no_destination: u64,
    /// RTP datagrams taken from the far party and withheld from the other
    /// side's, whose stated direction receives nothing (`SendOnly`,
    /// `Inactive`). None of them is activity.
    pub dropped_withheld: u64,
}

/// The counters of the relay as a whole, its directory's
/// ([`Directory`](crate::Directory)) and its media state's
/// ([`MediaSessions`](crate::MediaSessions)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayCounters {
    /// Datagrams at a port no session holds: never allocated, or released.
    pub dropped_unknown_port: u64,
    /// The sessions held now.
    pub sessions: usize,
    /// The pairs no session holds now. The directory knows no binds, so a pair
    /// another binder holds on the network counts as free.
    pub free_pairs: usize,
}
