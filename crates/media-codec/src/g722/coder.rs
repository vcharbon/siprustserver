//! G.722 as a codec.

use crate::codec::{
    Codec, DecodeError, Decoder, EncodeError, Encoder, Kind, Malformed, Params, Rate, Rates,
    Stated, Unsupported,
};
use crate::concealment::Concealer;

const SAMPLES_AN_OCTET: usize = 2;

/// G.722 at 64 kbit/s, the one mode RFC 3551 carries. Its coders run at
/// 16 kHz alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G722;

impl Codec for G722 {
    fn name(&self) -> &'static str {
        "G722"
    }

    fn rtp_clock(&self) -> u32 {
        8_000
    }

    fn static_type(&self) -> Option<u8> {
        Some(9)
    }

    fn rates(&self) -> Rates {
        Rates::Only(Rate::Hz16000)
    }

    fn decoder(&self, _: &Params, rate: Rate) -> Result<Box<dyn Decoder>, Unsupported> {
        match rate {
            Rate::Hz8000 => Err(Unsupported),
            Rate::Hz16000 => Ok(Box::new(G722Decoder {
                bands: Receiver::new(),
                concealer: Concealer::new(rate),
            })),
        }
    }

    fn encoder(&self, _: &Params, rate: Rate) -> Result<Box<dyn Encoder>, Unsupported> {
        match rate {
            Rate::Hz8000 => Err(Unsupported),
            Rate::Hz16000 => Ok(Box::new(Sender::new())),
        }
    }
}

/// The receiving end, silent.
struct Receiver;

impl Receiver {
    const fn new() -> Self {
        Self
    }

    fn take(&mut self, _octet: u8) -> [i16; 2] {
        [0; 2]
    }
}

/// A hole leaves the sub-bands as they were at its start: they adapt again
/// on what comes after it, while the concealed sound fades out.
struct G722Decoder {
    bands: Receiver,
    concealer: Concealer,
}

impl Decoder for G722Decoder {
    fn inspect(&self, payload: &[u8]) -> Result<Stated, Malformed> {
        match payload.len().checked_mul(SAMPLES_AN_OCTET) {
            None | Some(0) => Err(Malformed),
            Some(samples) => Ok(Stated { samples, kind: Kind::Speech, asks: None }),
        }
    }

    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        let Stated { samples, .. } = self.inspect(payload)?;
        let out = out.get_mut(..samples).ok_or(DecodeError::NoRoom)?;
        for (pair, octet) in out.as_chunks_mut().0.iter_mut().zip(payload) {
            *pair = self.bands.take(*octet);
        }
        self.concealer.heard(out);
        Ok(samples)
    }

    fn lost(&mut self, samples: usize, _next: Option<&[u8]>, out: &mut [i16]) -> usize {
        self.concealer.conceal(samples, out)
    }

    fn reset(&mut self) {
        self.bands = Receiver::new();
        self.concealer.reset();
    }
}

/// The sending end, silent.
struct Sender;

impl Sender {
    const fn new() -> Self {
        Self
    }

    fn octet(&mut self, _pair: [i16; 2]) -> u8 {
        0
    }
}

impl Encoder for Sender {
    fn frame(&self) -> usize {
        SAMPLES_AN_OCTET
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        let (pairs, rest) = pcm.as_chunks::<SAMPLES_AN_OCTET>();
        if !rest.is_empty() {
            return Err(EncodeError::PartialFrame);
        }
        let octets = pairs.len();
        let out = out.get_mut(..octets).ok_or(EncodeError::NoRoom)?;
        for (octet, pair) in out.iter_mut().zip(pairs) {
            *octet = self.octet(*pair);
        }
        Ok(octets)
    }

    fn reset(&mut self) {
        *self = Self::new();
    }
}
