//! The telephone-event payload (RFC 4733 §2.3): blocks of 4 octets, each an
//! event code, the end bit, the volume and the duration; one block per
//! event, several when consecutive events are packed into one packet
//! (§2.5.1.5).

use crate::out::WriteError;

/// The bytes of one event block (RFC 4733 §2.3).
pub const EVENT_BLOCK_LEN: usize = 4;

const END_BIT: u8 = 0x80;
const VOLUME_MASK: u8 = 0x3f;

/// The largest volume the 6 bits state, -63 dBm0, the quietest
/// (RFC 4733 §2.3.4).
pub const MAX_VOLUME: u8 = 63;

/// One telephone event (RFC 4733 §2.3): `volume` the power level in dBm0
/// with its sign dropped, `0..=63`, a larger value a quieter tone;
/// `duration` in timestamp units since the event's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelephoneEvent {
    pub event: u8,
    pub end: bool,
    pub volume: u8,
    pub duration: u16,
}

/// Why a payload is not telephone events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EventError {
    #[error("a payload of {0} bytes, not one or more event blocks of 4 (RFC 4733 §2.3, §2.5.1.5)")]
    Length(usize),
}

impl TelephoneEvent {
    /// The events `payload` holds, in order: one per 4-octet block, at
    /// least one (RFC 4733 §2.3, §2.5.2.4).
    pub fn parse_all(
        payload: &[u8],
    ) -> Result<impl ExactSizeIterator<Item = Self> + '_, EventError> {
        let (blocks, rest) = payload.as_chunks::<EVENT_BLOCK_LEN>();
        if blocks.is_empty() || !rest.is_empty() {
            return Err(EventError::Length(payload.len()));
        }
        Ok(blocks.iter().map(|b| Self::from_bytes(*b)))
    }

    /// The event of one block, its reserved bit ignored (RFC 4733 §2.3.3).
    pub const fn from_bytes(block: [u8; EVENT_BLOCK_LEN]) -> Self {
        let [event, flags, d0, d1] = block;
        Self {
            event,
            end: flags & END_BIT != 0,
            volume: flags & VOLUME_MASK,
            duration: u16::from_be_bytes([d0, d1]),
        }
    }

    /// The event's block, the reserved bit zero (RFC 4733 §2.3.3), or the
    /// refusal of a volume past 63. A fixed-size value, it takes no buffer:
    /// one block, or several concatenated, is the payload an
    /// [`RtpHeader`](crate::RtpHeader) writes.
    pub fn to_bytes(self) -> Result<[u8; EVENT_BLOCK_LEN], WriteError> {
        if self.volume > MAX_VOLUME {
            return Err(WriteError::VolumeOutOfRange(self.volume));
        }
        let [d0, d1] = self.duration.to_be_bytes();
        let end = if self.end { END_BIT } else { 0 };
        Ok([self.event, end | self.volume, d0, d1])
    }
}
