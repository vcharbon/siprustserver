//! What a codec is to a transcoder: its words in a description, its decoder
//! and its encoder.

use std::fmt::Debug;

use thiserror::Error;

/// The sampling rate of the PCM a coder is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rate {
    Hz8000,
    Hz16000,
}

impl Rate {
    /// Samples a second.
    pub const fn hz(self) -> u32 {
        match self {
            Rate::Hz8000 => 8_000,
            Rate::Hz16000 => 16_000,
        }
    }

    /// Samples in a millisecond.
    pub const fn per_ms(self) -> usize {
        match self {
            Rate::Hz8000 => 8,
            Rate::Hz16000 => 16,
        }
    }
}

/// The rates a codec makes its coders for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rates {
    Only(Rate),
    Both,
}

impl Rates {
    /// Whether a coder can be made for `rate`.
    pub fn holds(self, rate: Rate) -> bool {
        match self {
            Rates::Only(one) => one == rate,
            Rates::Both => true,
        }
    }
}

/// What two fmtp of one payload type came to. Only the codec that made the
/// octets reads them; the rest keeps and hands them on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Params(pub [u8; 8]);

/// A demand on what is sent to the one who asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateRequest {
    /// The highest mode to send, numbered as the codec numbers its modes.
    Mode(u8),
    /// The share of what was sent that did not arrive, in percent.
    Loss(u8),
}

/// What a payload carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Speech,
    /// A description of the background noise, standing for its samples.
    Noise,
    /// Time with no sound given for it.
    Nothing,
}

/// What a payload says of itself before it is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stated {
    /// The samples [`Decoder::decode`] writes for it, at the decoder's rate.
    pub samples: usize,
    pub kind: Kind,
    pub asks: Option<RateRequest>,
}

/// A payload that is not of the codec's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the payload is not of the codec's form")]
pub struct Malformed;

/// Why a payload was not decoded. The decoder's state is as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error(transparent)]
    Malformed(#[from] Malformed),
    #[error("the payload's samples do not fit the room given")]
    NoRoom,
}

/// Why samples were not encoded. The encoder's state is as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncodeError {
    #[error("the samples are not whole frames of the codec")]
    PartialFrame,
    #[error("the payload does not fit the room given")]
    NoRoom,
}

/// No coder of this codec runs at the rate, or under the parameters, asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the codec has no coder for this rate and these parameters")]
pub struct Unsupported;

/// An audio codec: a static value of the host's table, holding the options
/// the host sets. The first four methods are its rtpmap.
pub trait Codec: Debug + Sync {
    /// The encoding name.
    fn name(&self) -> &'static str;

    /// The RTP clock rate, which may differ from the sampling rate.
    fn rtp_clock(&self) -> u32;

    /// The encoding parameter of the rtpmap; `None` leaves it out.
    fn channels(&self) -> Option<u8> {
        None
    }

    /// The payload type RFC 3551 assigns.
    fn static_type(&self) -> Option<u8> {
        None
    }

    /// What its samples may be.
    fn rates(&self) -> Rates;

    /// The fmtp of each payload type added to an offer, one type an entry;
    /// an empty one is not written.
    fn offers(&self) -> &'static [&'static str] {
        &[""]
    }

    /// Our fmtp in an answer to the fmtp `offered`, empty for none; `None`
    /// when `offered` is a form not spoken here.
    fn answer(&self, offered: &str) -> Option<String> {
        let _ = offered;
        Some(String::new())
    }

    /// What our fmtp and the other party's come to for one payload type;
    /// `None` when they agree on nothing spoken here.
    fn agree(&self, ours: &str, theirs: &str) -> Option<Params> {
        let _ = (ours, theirs);
        Some(Params::default())
    }

    fn decoder(&self, params: &Params, rate: Rate) -> Result<Box<dyn Decoder>, Unsupported>;

    fn encoder(&self, params: &Params, rate: Rate) -> Result<Box<dyn Encoder>, Unsupported>;
}

/// The decoder of one stream. It allocates nothing after it is made.
pub trait Decoder: Send {
    /// Reads `payload` by its length and headers alone.
    fn inspect(&self, payload: &[u8]) -> Result<Stated, Malformed>;

    /// Decodes `payload` into the head of `out` and returns the samples
    /// written: those [`Decoder::inspect`] states.
    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError>;

    /// Fills a hole of `samples`, at the decoder's rate, into the head of
    /// `out`, in one call for the whole hole, and returns the samples
    /// written: fewer than asked where the codec conceals no further or `out`
    /// ends. The rest of the hole is silence, which the caller puts through
    /// its rate filter like any sound.
    ///
    /// `next` is the payload after the hole, still to be decoded. A codec
    /// that carries in it a copy of earlier sound writes the whole hole, the
    /// copy at its end.
    ///
    /// The work of a call has a part that does not fall with `samples`: a
    /// caller that bounds its work by the time it makes sound for counts the
    /// shortest hole as 2.5 ms at least.
    fn lost(&mut self, samples: usize, next: Option<&[u8]>, out: &mut [i16]) -> usize;

    /// Continues the background noise last described for `samples`, and
    /// returns the samples written: 0 for a codec that describes none.
    fn noise(&mut self, samples: usize, out: &mut [i16]) -> usize {
        let _ = (samples, out);
        0
    }

    /// Returns to the state of a new decoder: another source, or a leap in
    /// time.
    fn reset(&mut self);
}

/// The encoder of one stream. It allocates nothing after it is made.
pub trait Encoder: Send {
    /// The samples of one frame, at the encoder's rate.
    fn frame(&self) -> usize;

    /// Encodes `pcm`, any count of whole frames up to 60 ms, as one payload
    /// into the head of `out` and returns the octets written. As many octets
    /// as samples always suffice. None written means nothing to send: the
    /// timestamp goes on.
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError>;

    /// Takes a demand of the receiver of what this encoder makes.
    fn asked(&mut self, request: RateRequest) {
        let _ = request;
    }

    /// Returns to the state of a new encoder.
    fn reset(&mut self);
}
