//! G.722 at 64 kbit/s (ITU-T G.722 mode 1), written from the text and the
//! tables of §5 and §6 of the Recommendation: 16 kHz, an octet for two
//! samples, its RTP clock 8 kHz (RFC 3551 §4.5.2).

mod band;
mod coder;
mod qmf;
mod tables;

pub use coder::G722;
