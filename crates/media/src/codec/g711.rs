//! G.711 codec — PCMA (A-law, PT 8) and PCMU (µ-law, PT 0).
//!
//! Slices of 16-bit linear PCM to and from the 8-bit companded G.711
//! representations, each sample through [`rtp_player_core`]'s coder. Used by
//! the media RTP stack to frame audio and by the audio comparator's
//! transcoding-robustness test.

pub fn alaw_encode(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().map(|&s| rtp_player_core::alaw_encode(s)).collect()
}

pub fn alaw_decode(alaw: &[u8]) -> Vec<i16> {
    alaw.iter().map(|&b| rtp_player_core::alaw_decode(b)).collect()
}

pub fn mulaw_encode(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().map(|&s| rtp_player_core::mulaw_encode(s)).collect()
}

pub fn mulaw_decode(mulaw: &[u8]) -> Vec<i16> {
    mulaw.iter().map(|&b| rtp_player_core::mulaw_decode(b)).collect()
}

/// G.711 codec selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G711Codec {
    Pcma,
    Pcmu,
}

impl G711Codec {
    /// The SDP `a=rtpmap` encoding name.
    pub fn as_str(self) -> &'static str {
        match self {
            G711Codec::Pcma => "PCMA",
            G711Codec::Pcmu => "PCMU",
        }
    }

    /// Parse an SDP encoding name (case-sensitive, as written on the wire).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "PCMA" => Some(G711Codec::Pcma),
            "PCMU" => Some(G711Codec::Pcmu),
            _ => None,
        }
    }
}

/// Round-trip PCM through a G.711 codec — models what a transcoding leg does.
pub fn g711_round_trip(pcm: &[i16], codec: G711Codec) -> Vec<i16> {
    match codec {
        G711Codec::Pcma => alaw_decode(&alaw_encode(pcm)),
        G711Codec::Pcmu => mulaw_decode(&mulaw_encode(pcm)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Silence is each law's idle byte, and a loud sample reads back as the
    /// middle of its own law's interval.
    #[test]
    fn each_codec_codes_by_its_own_law() {
        assert_eq!(alaw_encode(&[0]), [0xd5]);
        assert_eq!(mulaw_encode(&[0]), [0xff]);
        let pcm = [0, 8_000, -8_000];
        assert_eq!(g711_round_trip(&pcm, G711Codec::Pcma), [8, 8_064, -8_064]);
        assert_eq!(g711_round_trip(&pcm, G711Codec::Pcmu), [0, 7_932, -7_932]);
    }
}
