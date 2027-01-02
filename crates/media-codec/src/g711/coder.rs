//! G.711 as a codec: an octet a sample at 8 kHz (RFC 3551 §4.5.14).

use super::Law;
use crate::codec::{
    Codec, DecodeError, Decoder, EncodeError, Encoder, Kind, Malformed, Params, Rate, Rates,
    Stated, Unsupported,
};
use crate::concealment::Concealer;

/// G.711 under one law.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G711(Law);

/// G.711 A-law.
pub static PCMA: G711 = G711(Law::A);

/// G.711 μ-law.
pub static PCMU: G711 = G711(Law::Mu);

impl Codec for G711 {
    fn name(&self) -> &'static str {
        match self.0 {
            Law::A => "PCMA",
            Law::Mu => "PCMU",
        }
    }

    fn rtp_clock(&self) -> u32 {
        8_000
    }

    fn static_type(&self) -> Option<u8> {
        Some(match self.0 {
            Law::A => 8,
            Law::Mu => 0,
        })
    }

    fn rates(&self) -> Rates {
        Rates::Only(Rate::Hz8000)
    }

    fn decoder(&self, _: &Params, rate: Rate) -> Result<Box<dyn Decoder>, Unsupported> {
        match rate {
            Rate::Hz8000 => {
                Ok(Box::new(G711Decoder { law: self.0, concealer: Concealer::new(rate) }))
            }
            Rate::Hz16000 => Err(Unsupported),
        }
    }

    fn encoder(&self, _: &Params, rate: Rate) -> Result<Box<dyn Encoder>, Unsupported> {
        match rate {
            Rate::Hz8000 => Ok(Box::new(G711Encoder(self.0))),
            Rate::Hz16000 => Err(Unsupported),
        }
    }
}

struct G711Decoder {
    law: Law,
    concealer: Concealer,
}

impl Decoder for G711Decoder {
    fn inspect(&self, payload: &[u8]) -> Result<Stated, Malformed> {
        match payload.len() {
            0 => Err(Malformed),
            samples => Ok(Stated { samples, kind: Kind::Speech, asks: None }),
        }
    }

    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        let Stated { samples, .. } = self.inspect(payload)?;
        let out = out.get_mut(..samples).ok_or(DecodeError::NoRoom)?;
        for (sample, code) in out.iter_mut().zip(payload) {
            *sample = self.law.decode(*code);
        }
        self.concealer.heard(out);
        Ok(samples)
    }

    fn lost(&mut self, samples: usize, _next: Option<&[u8]>, out: &mut [i16]) -> usize {
        self.concealer.conceal(samples, out)
    }

    fn reset(&mut self) {
        self.concealer.reset();
    }
}

struct G711Encoder(Law);

impl Encoder for G711Encoder {
    fn frame(&self) -> usize {
        1
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        let out = out.get_mut(..pcm.len()).ok_or(EncodeError::NoRoom)?;
        for (code, sample) in out.iter_mut().zip(pcm) {
            *code = self.0.encode(*sample);
        }
        Ok(pcm.len())
    }

    fn reset(&mut self) {}
}
