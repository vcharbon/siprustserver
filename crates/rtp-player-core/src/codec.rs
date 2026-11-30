//! The codecs a stream plays, with their static payload types (RFC 3551 §6):
//! G.711 μ-law and A-law, one octet per sample at 8 kHz (§4.5.14), which a
//! listener decodes; and G.729 in its frame shape alone (§4.5.6), opaque
//! frames of its size and timing whose octets encode no speech.

use crate::g711::{alaw_decode, alaw_encode, mulaw_decode, mulaw_encode};

/// The samples of one G.729 frame: 10 ms at 8 kHz (RFC 3551 §4.5.6).
pub const G729_FRAME_SAMPLES: usize = 80;

/// The octets of one G.729 speech frame (RFC 3551 §4.5.6).
pub const G729_FRAME_OCTETS: usize = 10;

/// The octet every opaque G.729 frame is made of.
const OPAQUE_OCTET: u8 = 0;

/// A codec a stream plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codec {
    /// μ-law, payload type 0.
    #[default]
    Pcmu,
    /// A-law, payload type 8.
    Pcma,
    /// G.729's frame shape, payload type 18: each 10 ms of samples one
    /// speech frame of 10 zero octets, the size and timing a relay
    /// forwards; no speech is encoded, so no listener decodes it, and no
    /// comfort-noise frame is sent (a silence sends nothing).
    G729Opaque,
}

impl Codec {
    /// The static payload type number (RFC 3551 §6).
    pub const fn payload_number(self) -> u8 {
        match self {
            Self::Pcmu => 0,
            Self::Pcma => 8,
            Self::G729Opaque => 18,
        }
    }

    /// The codec a listener decodes the static payload type `number` with:
    /// G.711's alone.
    pub const fn of_payload_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::Pcmu),
            8 => Some(Self::Pcma),
            _ => None,
        }
    }

    /// The codec a stream plays the static payload type `number` with: a
    /// G.711 one, or G.729's frame shape.
    pub const fn playing_payload_number(number: u8) -> Option<Self> {
        match number {
            18 => Some(Self::G729Opaque),
            _ => Self::of_payload_number(number),
        }
    }

    /// The samples a packet's frames hold whole: one for G.711, a G.729
    /// frame's 80 for G.729.
    pub const fn frame_samples(self) -> usize {
        match self {
            Self::Pcmu | Self::Pcma => 1,
            Self::G729Opaque => G729_FRAME_SAMPLES,
        }
    }

    /// The octets of `samples`: for G.711 one per sample, in order; for
    /// G.729 one opaque frame per 80 samples, a last partial frame filled.
    pub fn encode(self, samples: &[i16]) -> Vec<u8> {
        let encode = match self {
            Self::Pcmu => mulaw_encode,
            Self::Pcma => alaw_encode,
            Self::G729Opaque => {
                let frames = samples.len().div_ceil(G729_FRAME_SAMPLES);
                return vec![OPAQUE_OCTET; frames.saturating_mul(G729_FRAME_OCTETS)];
            }
        };
        samples.iter().map(|s| encode(*s)).collect()
    }

    /// The samples, at 8 kHz, that `octets` of this codec's payload last.
    pub fn samples_of(self, octets: usize) -> usize {
        match self {
            Self::Pcmu | Self::Pcma => octets,
            Self::G729Opaque => (octets / G729_FRAME_OCTETS).saturating_mul(G729_FRAME_SAMPLES),
        }
    }

    /// The samples of `octets` appended to `out`, one per octet, in order;
    /// none for G.729's opaque frames, which encode no speech.
    pub fn decode_into(self, octets: &[u8], out: &mut Vec<i16>) {
        let decode = match self {
            Self::Pcmu => mulaw_decode,
            Self::Pcma => alaw_decode,
            Self::G729Opaque => return,
        };
        out.extend(octets.iter().map(|o| decode(*o)));
    }
}
