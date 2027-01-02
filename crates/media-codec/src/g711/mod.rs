//! G.711 in both laws: the companding, the codec, and the map between the
//! laws.

mod coder;
mod companding;
mod map;

pub use coder::{G711, PCMA, PCMU};
pub use companding::{alaw_decode, alaw_encode, mulaw_decode, mulaw_encode};
pub use map::LawMap;

/// A companding law of G.711.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Law {
    A,
    Mu,
}

impl Law {
    /// The sample of `code`.
    pub fn decode(self, code: u8) -> i16 {
        match self {
            Law::A => alaw_decode(code),
            Law::Mu => mulaw_decode(code),
        }
    }

    /// The code of `sample`.
    pub fn encode(self, sample: i16) -> u8 {
        match self {
            Law::A => alaw_encode(sample),
            Law::Mu => mulaw_encode(sample),
        }
    }
}
