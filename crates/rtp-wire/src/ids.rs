//! The identifiers an RTP header carries: the synchronization source and
//! the payload type (RFC 3550 §5.1). Neither is a number to compute with;
//! each orders as its wire value, so either keys an ordered map.

/// A synchronization or contributing source identifier, SSRC or CSRC
/// (RFC 3550 §5.1, §8): 32 bits naming one source of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ssrc(u32);

impl Ssrc {
    /// The source named by the wire value `value`.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The wire value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// An RTP payload type (RFC 3550 §5.1): the 7 bits after the marker bit,
/// `0..=127`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// The payload type `value`, or `None` past 127.
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 0x7f {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The payload type in the low 7 bits of `octet`, its high bit (the
    /// marker, in an RTP header) ignored.
    pub(crate) const fn of_low_bits(octet: u8) -> Self {
        Self(octet & 0x7f)
    }

    /// The ticks a second of the RTP clock of a payload type RFC 3551 §6 assigns
    /// for good; `None`: a dynamic, reserved or unassigned one.
    pub const fn static_clock_rate(self) -> Option<u32> {
        match self.0 {
            0 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 13 | 15 | 18 => Some(8_000),
            6 => Some(16_000),
            10 | 11 => Some(44_100),
            14 | 25 | 26 | 28 | 31..=34 => Some(90_000),
            16 => Some(11_025),
            17 => Some(22_050),
            _ => None,
        }
    }

    /// The value, `0..=127`.
    pub const fn get(self) -> u8 {
        self.0
    }
}
