//! The codecs a stream plays: G.711 μ-law and A-law, one octet per sample at
//! 8 kHz, with their static payload types (RFC 3551 §4.5.14, §6).

use crate::g711::{alaw_decode, alaw_encode, mulaw_decode, mulaw_encode};

/// A G.711 codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codec {
    /// μ-law, payload type 0.
    #[default]
    Pcmu,
    /// A-law, payload type 8.
    Pcma,
}

impl Codec {
    /// The static payload type number (RFC 3551 §6).
    pub const fn payload_number(self) -> u8 {
        match self {
            Self::Pcmu => 0,
            Self::Pcma => 8,
        }
    }

    /// The codec of the static payload type `number`, if it is G.711.
    pub const fn of_payload_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::Pcmu),
            8 => Some(Self::Pcma),
            _ => None,
        }
    }

    /// The octets of `samples`, one per sample, in order.
    pub fn encode(self, samples: &[i16]) -> Vec<u8> {
        let encode = match self {
            Self::Pcmu => mulaw_encode,
            Self::Pcma => alaw_encode,
        };
        samples.iter().map(|s| encode(*s)).collect()
    }

    /// The samples of `octets` appended to `out`, one per octet, in order.
    pub fn decode_into(self, octets: &[u8], out: &mut Vec<i16>) {
        let decode = match self {
            Self::Pcmu => mulaw_decode,
            Self::Pcma => alaw_decode,
        };
        out.extend(octets.iter().map(|o| decode(*o)));
    }
}
