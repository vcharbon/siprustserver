//! A codec for the tests of what drives codecs: every part of the traits that
//! the built-in ones leave at its default is used here.

use crate::codec::{
    Codec, DecodeError, Decoder, EncodeError, Encoder, Kind, Malformed, Params, Rate, RateRequest,
    Rates, Stated, Unsupported,
};
use crate::g711::{mulaw_decode, mulaw_encode};

const FRAME_MS: usize = 5;
const MOST_FRAMES: usize = 12;
/// The codes of the longest packet, one a millisecond.
const MOST_CODES: usize = FRAME_MS * MOST_FRAMES;
const HEAD: usize = 3;
const NO_REQUEST: u8 = 0xff;
const LOSS: u8 = 0x80;
const HIGHEST_MODE: u8 = 7;

/// A packet no sample of which is louder is noise.
const QUIET: u16 = 64;

/// The codec: an RTP clock and a channel count that are not its PCM's, at
/// either rate, in two forms told apart by the fmtp `form=1` and `form=2`, a
/// payload type each. A payload of one form is malformed in the other.
///
/// A payload is a head of three octets and 1 to 12 frames of 5 ms: the
/// request, 0xff for none; the form, the kind and the frames; the mode and
/// the frames copied from the packet before. Then a μ-law code for each
/// millisecond, those copied first, or the one of the noise's level.
///
/// The encoder states a quiet packet as noise and sends nothing while it
/// lasts. It copies no more than it carries, and none once asked with a loss
/// of 0. Nothing is concealed but by the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestCodec;

impl TestCodec {
    /// Puts `request` in `payload`, one of this codec.
    pub fn ask(payload: &mut [u8], request: RateRequest) {
        if let Some(octet) = payload.first_mut() {
            *octet = match request {
                RateRequest::Mode(mode) => mode.min(HIGHEST_MODE),
                RateRequest::Loss(percent) => LOSS | percent.min(100),
            };
        }
    }

    /// The mode `payload` was encoded at: the last one asked for, else 7.
    pub fn mode(payload: &[u8]) -> Option<u8> {
        payload.get(2).map(|octet| octet >> 4)
    }
}

/// The form an fmtp names, the first where it names none.
fn form(fmtp: &str) -> Option<Form> {
    match fmtp.trim() {
        "" | "form=1" => Some(Form::One),
        "form=2" => Some(Form::Two),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    One,
    Two,
}

impl Form {
    fn of(params: &Params) -> Result<Self, Unsupported> {
        match params.0 {
            [0, ..] => Ok(Form::One),
            [1, ..] => Ok(Form::Two),
            _ => Err(Unsupported),
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Form::One => 0,
            Form::Two => 0x80,
        }
    }
}

impl Codec for TestCodec {
    fn name(&self) -> &'static str {
        "TEST"
    }

    fn rtp_clock(&self) -> u32 {
        48_000
    }

    fn channels(&self) -> Option<u8> {
        Some(2)
    }

    fn rates(&self) -> Rates {
        Rates::Both
    }

    fn offers(&self) -> &'static [&'static str] {
        &["form=1", "form=2"]
    }

    fn answer(&self, offered: &str) -> Option<String> {
        form(offered).map(|form| match form {
            Form::One => "form=1".to_owned(),
            Form::Two => "form=2".to_owned(),
        })
    }

    fn agree(&self, ours: &str, theirs: &str) -> Option<Params> {
        let form = form(ours).filter(|ours| Some(*ours) == form(theirs))?;
        Some(Params([u8::from(form == Form::Two), 0, 0, 0, 0, 0, 0, 0]))
    }

    fn decoder(&self, params: &Params, rate: Rate) -> Result<Box<dyn Decoder>, Unsupported> {
        let form = Form::of(params)?;
        Ok(Box::new(TestDecoder { form, per_ms: rate.per_ms(), noise: None }))
    }

    fn encoder(&self, params: &Params, rate: Rate) -> Result<Box<dyn Encoder>, Unsupported> {
        let form = Form::of(params)?;
        Ok(Box::new(TestEncoder {
            form,
            per_ms: rate.per_ms(),
            mode: HIGHEST_MODE,
            copies: true,
            sent: Vec::with_capacity(MOST_CODES),
            quiet: false,
        }))
    }
}

/// A payload read.
struct Read<'a> {
    asks: Option<RateRequest>,
    kind: Kind,
    codes: usize,
    copied: &'a [u8],
    own: &'a [u8],
}

fn read(form: Form, payload: &[u8]) -> Result<Read<'_>, Malformed> {
    let [request, shape, inside, body @ ..] = payload else { return Err(Malformed) };
    let asks = match *request {
        NO_REQUEST => None,
        mode if mode <= HIGHEST_MODE => Some(RateRequest::Mode(mode)),
        loss if (LOSS..=LOSS | 100).contains(&loss) => Some(RateRequest::Loss(loss & !LOSS)),
        _ => return Err(Malformed),
    };
    let (frames, copies) = (usize::from(shape & 0x0f), usize::from(inside & 0x0f));
    let of_the_form = shape & 0x80 == form.bit();
    if !of_the_form || !(1..=MOST_FRAMES).contains(&frames) || copies > frames {
        return Err(Malformed);
    }
    let codes = frames.saturating_mul(FRAME_MS);
    let (copied, own) = body.split_at_checked(copies.saturating_mul(FRAME_MS)).ok_or(Malformed)?;
    let (kind, octets) = match shape & 0x70 {
        0x00 => (Kind::Speech, codes),
        0x10 => (Kind::Noise, 1),
        0x20 => (Kind::Nothing, 0),
        _ => return Err(Malformed),
    };
    if own.len() != octets || (kind != Kind::Speech && copies > 0) {
        return Err(Malformed);
    }
    Ok(Read { asks, kind, codes, copied, own })
}

struct TestDecoder {
    form: Form,
    per_ms: usize,
    noise: Option<i16>,
}

/// The codes, each for its millisecond.
fn sounded(codes: &[u8], per_ms: usize, out: &mut [i16]) {
    for (millisecond, code) in out.chunks_mut(per_ms.max(1)).zip(codes) {
        millisecond.fill(mulaw_decode(*code));
    }
}

impl Decoder for TestDecoder {
    fn inspect(&self, payload: &[u8]) -> Result<Stated, Malformed> {
        let Read { asks, kind, codes, .. } = read(self.form, payload)?;
        Ok(Stated { samples: codes.saturating_mul(self.per_ms), kind, asks })
    }

    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        let Read { kind, codes, own, .. } = read(self.form, payload)?;
        let samples = codes.saturating_mul(self.per_ms);
        let out = out.get_mut(..samples).ok_or(DecodeError::NoRoom)?;
        match kind {
            Kind::Speech => sounded(own, self.per_ms, out),
            Kind::Noise => {
                self.noise = own.first().map(|code| mulaw_decode(*code));
                self.noise(samples, out);
            }
            Kind::Nothing => out.fill(0),
        }
        Ok(samples)
    }

    fn lost(&mut self, samples: usize, next: Option<&[u8]>, out: &mut [i16]) -> usize {
        let next = next.and_then(|payload| read(self.form, payload).ok());
        let Some(Read { copied: copied @ [_, ..], .. }) = next else { return 0 };
        let copy = copied.len().saturating_mul(self.per_ms);
        for (sample, at) in out.iter_mut().take(samples).zip(0..) {
            let place = copy.checked_sub(samples.saturating_sub(at));
            let code = place.and_then(|place| copied.get(place.checked_div(self.per_ms)?));
            *sample = code.map_or(0, |code| mulaw_decode(*code));
        }
        samples.min(out.len())
    }

    /// The level and its opposite in turn.
    fn noise(&mut self, samples: usize, out: &mut [i16]) -> usize {
        let Some(level) = self.noise else { return 0 };
        let written = samples.min(out.len());
        for pair in out.get_mut(..written).unwrap_or_default().chunks_mut(2) {
            pair.fill(level.saturating_neg());
            if let Some(first) = pair.first_mut() {
                *first = level;
            }
        }
        written
    }

    fn reset(&mut self) {
        self.noise = None;
    }
}

struct TestEncoder {
    form: Form,
    per_ms: usize,
    mode: u8,
    copies: bool,
    /// The codes of the packet before, none where it was noise or nothing.
    sent: Vec<u8>,
    quiet: bool,
}

impl TestEncoder {
    /// The codes of the packet before that a packet of `frames` carries.
    fn copied(&self, frames: usize) -> &[u8] {
        let most = if self.copies { frames.saturating_mul(FRAME_MS) } else { 0 };
        self.sent.get(self.sent.len().saturating_sub(most)..).unwrap_or_default()
    }
}

/// `octets` into the head of `out`; what does not fit is left.
fn put<'a>(octets: impl IntoIterator<Item = &'a u8>, out: &mut [u8]) {
    for (place, octet) in out.iter_mut().zip(octets) {
        *place = *octet;
    }
}

impl Encoder for TestEncoder {
    fn frame(&self) -> usize {
        self.per_ms.saturating_mul(FRAME_MS)
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        if !pcm.len().is_multiple_of(self.frame()) {
            return Err(EncodeError::PartialFrame);
        }
        let codes = pcm.len().checked_div(self.per_ms).unwrap_or(0);
        let frames = codes.checked_div(FRAME_MS).unwrap_or(0);
        if frames > MOST_FRAMES {
            return Err(EncodeError::NoRoom);
        }
        let Some(first) = pcm.first() else { return Ok(0) };
        let quiet = pcm.iter().all(|sample| sample.unsigned_abs() <= QUIET);
        if quiet && self.quiet {
            return Ok(0);
        }
        let copied = if quiet { &[] } else { self.copied(frames) };
        let own = if quiet { 1 } else { codes };
        let room = out.get_mut(..HEAD.saturating_add(copied.len()).saturating_add(own));
        let out = room.ok_or(EncodeError::NoRoom)?;
        let copies = copied.len().checked_div(FRAME_MS).unwrap_or(0);
        let small = |count: usize| u8::try_from(count).unwrap_or(0);
        let shape = self.form.bit() | (u8::from(quiet) << 4) | small(frames);
        let head = [NO_REQUEST, shape, (self.mode << 4) | small(copies)];
        put(head.iter().chain(copied), out);
        let from = HEAD.saturating_add(copied.len());
        let body = out.get_mut(from..).unwrap_or_default();
        self.sent.clear();
        if quiet {
            put(&[mulaw_encode(*first)], body);
        } else {
            self.sent.extend(pcm.iter().step_by(self.per_ms).map(|sample| mulaw_encode(*sample)));
            put(&self.sent, body);
        }
        self.quiet = quiet;
        Ok(out.len())
    }

    fn asked(&mut self, request: RateRequest) {
        match request {
            RateRequest::Mode(mode) => self.mode = mode.min(HIGHEST_MODE),
            RateRequest::Loss(percent) => self.copies = percent > 0,
        }
    }

    fn reset(&mut self) {
        self.mode = HIGHEST_MODE;
        self.copies = true;
        self.sent.clear();
        self.quiet = false;
    }
}
