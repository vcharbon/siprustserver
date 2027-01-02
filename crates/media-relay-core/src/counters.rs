//! What a relay counts: per side and direction, packets and bytes, and the
//! datagrams it drops, by reason.

use crate::answers::Unsealed;

/// Packets and bytes of one direction. Both saturate at `u64::MAX`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flow {
    pub packets: u64,
    pub bytes: u64,
}

impl Flow {
    pub(crate) fn add(&mut self, len: usize) {
        self.absorb(&Self { packets: 1, bytes: u64::try_from(len).unwrap_or(u64::MAX) });
    }

    fn absorb(&mut self, other: &Self) {
        let Self { packets, bytes } = other;
        self.packets = self.packets.saturating_add(*packets);
        self.bytes = self.bytes.saturating_add(*bytes);
    }
}

/// The counters of one side. `received` is what its far party sent to its
/// ports and the relay took; `sent` is what the relay decided to send from its
/// ports to its far party, whether or not the network took it. A drop is
/// counted on the side the datagram arrived on: one the port does not take is
/// in no flow, one with no destination or withheld is in that side's
/// `received` and in no `sent`.
///
/// RTCP is told from RTP by its bytes where either side is secured. In a session
/// in the clear it is told by the port, and RTCP on a shared port (RFC 5761)
/// counts as RTP here; [`SideStatistics`](crate::SideStatistics) tells it by its
/// bytes there too.
///
/// On a secured side `received` counts protected datagrams once they
/// authenticated, and `sent` protected ones once they were sealed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SideCounters {
    pub received: Flow,
    /// What of `received` is RTCP.
    pub received_rtcp: Flow,
    pub sent: Flow,
    /// What of `sent` is RTCP.
    pub sent_rtcp: Flow,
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
    /// Datagrams refused as [`Malformed`](crate::DropReason::Malformed).
    pub dropped_malformed: u64,
    /// Datagrams refused as [`NotAuthentic`](crate::DropReason::NotAuthentic).
    pub dropped_not_authentic: u64,
    /// Datagrams refused as [`Replayed`](crate::DropReason::Replayed).
    pub dropped_replayed: u64,
    /// Datagrams refused as [`KeySpent`](crate::DropReason::KeySpent).
    pub dropped_key_spent: u64,
    /// Datagrams decided toward the side and not sealed.
    pub unsealed: Unseals,
}

impl SideCounters {
    /// Add what `other` counts to each of these.
    pub fn absorb(&mut self, other: &Self) {
        let Self {
            received,
            received_rtcp,
            sent,
            sent_rtcp,
            dropped_strict_source,
            dropped_not_stated,
            dropped_no_destination,
            dropped_withheld,
            dropped_malformed,
            dropped_not_authentic,
            dropped_replayed,
            dropped_key_spent,
            unsealed,
        } = other;
        self.received.absorb(received);
        self.received_rtcp.absorb(received_rtcp);
        self.sent.absorb(sent);
        self.sent_rtcp.absorb(sent_rtcp);
        for (counter, counted) in [
            (&mut self.dropped_strict_source, dropped_strict_source),
            (&mut self.dropped_not_stated, dropped_not_stated),
            (&mut self.dropped_no_destination, dropped_no_destination),
            (&mut self.dropped_withheld, dropped_withheld),
            (&mut self.dropped_malformed, dropped_malformed),
            (&mut self.dropped_not_authentic, dropped_not_authentic),
            (&mut self.dropped_replayed, dropped_replayed),
            (&mut self.dropped_key_spent, dropped_key_spent),
        ] {
            *counter = counter.saturating_add(*counted);
        }
        self.unsealed.absorb(unsealed);
    }

    /// The side took `len` bytes from its far party.
    pub(crate) fn took(&mut self, len: usize, is_rtcp: bool) {
        self.received.add(len);
        if is_rtcp {
            self.received_rtcp.add(len);
        }
    }

    /// `len` bytes leave for the side's far party.
    pub(crate) fn sends(&mut self, len: usize, is_rtcp: bool) {
        self.sent.add(len);
        if is_rtcp {
            self.sent_rtcp.add(len);
        }
    }
}

/// The datagrams decided toward a secured side and not sent, by cause
/// ([`Unsealed`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unseals {
    pub withdrawn: u64,
    pub malformed: u64,
    pub repeated: u64,
    pub unconfirmed: u64,
    pub key_spent: u64,
}

impl Unseals {
    fn absorb(&mut self, other: &Self) {
        let Self { withdrawn, malformed, repeated, unconfirmed, key_spent } = other;
        for (counter, counted) in [
            (&mut self.withdrawn, withdrawn),
            (&mut self.malformed, malformed),
            (&mut self.repeated, repeated),
            (&mut self.unconfirmed, unconfirmed),
            (&mut self.key_spent, key_spent),
        ] {
            *counter = counter.saturating_add(*counted);
        }
    }

    pub(crate) fn count(&mut self, why: Unsealed) {
        let counter = match why {
            Unsealed::Withdrawn => &mut self.withdrawn,
            Unsealed::Malformed => &mut self.malformed,
            Unsealed::Repeated => &mut self.repeated,
            Unsealed::Unconfirmed => &mut self.unconfirmed,
            Unsealed::KeySpent => &mut self.key_spent,
        };
        *counter = counter.saturating_add(1);
    }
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
