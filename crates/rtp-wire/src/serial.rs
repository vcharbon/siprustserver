//! The sequence number and the timestamp of an RTP packet (RFC 3550 §5.1):
//! numbers that wrap, compared and subtracted only by serial number
//! arithmetic (RFC 1982 §3). Neither orders as a plain integer: past a wrap
//! the smaller value is the later one.

/// An RTP sequence number (RFC 3550 §5.1): 16 bits, one step per packet,
/// wrapping from 65535 to 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Seq(u16);

impl Seq {
    /// The sequence number of the wire value `value`.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// The wire value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The steps from `self` forward to `to`, in `-32768..=32767`: positive
    /// when `to` is after `self`, negative when before. Two numbers 32768
    /// apart, a pair RFC 1982 §3.2 leaves undefined, are `-32768` apart
    /// whichever comes first, and neither is after the other.
    pub const fn distance(self, to: Self) -> i16 {
        to.0.wrapping_sub(self.0).cast_signed()
    }

    /// Whether `self` is after `other` (RFC 1982 §3.2): fewer than 32768
    /// steps forward from it.
    pub const fn is_after(self, other: Self) -> bool {
        other.distance(self) > 0
    }

    /// The sequence number `steps` after `self`, past a wrap included.
    pub const fn advanced_by(self, steps: u16) -> Self {
        Self(self.0.wrapping_add(steps))
    }
}

/// An RTP timestamp (RFC 3550 §5.1): 32 bits of the media clock, wrapping
/// from 2^32 - 1 to 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp(u32);

impl Timestamp {
    /// The timestamp of the wire value `value`.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The wire value.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The clock ticks from `self` forward to `to`, in
    /// `-2^31..=2^31 - 1`: positive when `to` is after `self`, negative when
    /// before. Two timestamps 2^31 apart, a pair RFC 1982 §3.2 leaves
    /// undefined, are `-2^31` apart whichever comes first, and neither is
    /// after the other.
    pub const fn distance(self, to: Self) -> i32 {
        to.0.wrapping_sub(self.0).cast_signed()
    }

    /// Whether `self` is after `other` (RFC 1982 §3.2): fewer than 2^31
    /// ticks forward from it.
    pub const fn is_after(self, other: Self) -> bool {
        other.distance(self) > 0
    }

    /// The timestamp `ticks` after `self`, past a wrap included.
    pub const fn advanced_by(self, ticks: u32) -> Self {
        Self(self.0.wrapping_add(ticks))
    }
}
