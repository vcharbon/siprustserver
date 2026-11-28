//! The telephone-event payload (RFC 4733 §2.3): an event code, the end
//! bit, the volume and the duration, 4 octets read and written.

use crate::out::WriteError;

/// The bytes of the payload (RFC 4733 §2.3).
pub const EVENT_PAYLOAD_LEN: usize = 4;

const END_BIT: u8 = 0x80;
const VOLUME_MASK: u8 = 0x3f;

/// The loudest volume the 6 bits state, in -dBm0 (RFC 4733 §2.3.4).
pub const MAX_VOLUME: u8 = 63;

/// One telephone-event payload (RFC 4733 §2.3): `volume` in -dBm0,
/// `0..=63`; `duration` in timestamp units since the event's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelephoneEvent {
    pub event: u8,
    pub end: bool,
    pub volume: u8,
    pub duration: u16,
}

/// Why a payload is not a telephone event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EventError {
    #[error("a payload of {0} bytes, not the 4 of a telephone event (RFC 4733 §2.3)")]
    Length(usize),
}

impl TelephoneEvent {
    /// The event `payload` holds; its reserved bit ignored (RFC 4733
    /// §2.3.3).
    pub fn parse(payload: &[u8]) -> Result<Self, EventError> {
        let [event, flags, d0, d1] = <[u8; EVENT_PAYLOAD_LEN]>::try_from(payload)
            .map_err(|_| EventError::Length(payload.len()))?;
        Ok(Self {
            event,
            end: flags & END_BIT != 0,
            volume: flags & VOLUME_MASK,
            duration: u16::from_be_bytes([d0, d1]),
        })
    }

    /// The payload's 4 octets, the reserved bit zero (RFC 4733 §2.3.3), or
    /// the refusal of a volume past 63. A fixed-size value, it takes no
    /// buffer: it is the payload an [`RtpHeader`](crate::RtpHeader) writes.
    pub fn to_bytes(self) -> Result<[u8; EVENT_PAYLOAD_LEN], WriteError> {
        if self.volume > MAX_VOLUME {
            return Err(WriteError::VolumeOutOfRange(self.volume));
        }
        let [d0, d1] = self.duration.to_be_bytes();
        let end = if self.end { END_BIT } else { 0 };
        Ok([self.event, end | self.volume, d0, d1])
    }
}
