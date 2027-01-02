//! One case of the coders' lane: bytes read as the calls a stream makes of
//! one codec's decoder and encoder. A decoder writes the samples it states
//! or refuses, a hole takes no more than it is and than the codec conceals,
//! nothing is written past what is answered, and a payload holds as many
//! octets as samples at most.

use media_codec::testkit::TestCodec;
use media_codec::{Codec, Decoder, Encoder, Params, Rate, RateRequest, G722, PCMA, PCMU};

/// Each codec at its rate, and the most of a hole it fills, in milliseconds.
pub const CODECS: [(&dyn Codec, Rate, usize); 5] = [
    (&PCMA, Rate::Hz8000, 60),
    (&PCMU, Rate::Hz8000, 60),
    (&G722, Rate::Hz16000, 60),
    (&TestCodec, Rate::Hz8000, usize::MAX),
    (&TestCodec, Rate::Hz16000, usize::MAX),
];

/// The codecs of [`CODECS`], the first ones, that describe no noise.
#[allow(dead_code)]
pub const BUILT_IN: usize = 3;

/// The most room a call is given, in the steps an octet counts.
const ROOM: usize = 255 * ROOM_STEP;
const ROOM_STEP: usize = 8;
const UNTOUCHED: i16 = 12_345;

/// The calls that gave something, by kind.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tally {
    pub decoded: u64,
    pub concealed: u64,
    pub encoded: u64,
    pub noise: u64,
}

/// The input's bytes, 0 past its end.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn octet(&mut self) -> u8 {
        let [first, rest @ ..] = self.0 else { return 0 };
        self.0 = rest;
        *first
    }

    fn count(&mut self) -> usize {
        usize::from(u16::from_le_bytes([self.octet(), self.octet()]))
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

struct Run<'a> {
    input: Bytes<'a>,
    most: usize,
    decoder: Box<dyn Decoder>,
    encoder: Box<dyn Encoder>,
    out: [i16; ROOM],
    tally: Tally,
}

/// Runs the case `input` holds: the codec, then one call after another.
pub fn case(input: &[u8]) -> Tally {
    let mut input = Bytes(input);
    let (codec, rate, most) = CODECS[usize::from(input.octet()) % CODECS.len()];
    let params = Params::default();
    let mut run = Run {
        input,
        most: most.saturating_mul(rate.per_ms()),
        decoder: codec.decoder(&params, rate).unwrap(),
        encoder: codec.encoder(&params, rate).unwrap(),
        out: [UNTOUCHED; ROOM],
        tally: Tally::default(),
    };
    while !run.input.0.is_empty() {
        run.step();
    }
    run.tally
}

impl Run<'_> {
    /// One call: an octet for which, one for its room, then what it takes.
    fn step(&mut self) {
        let call = self.input.octet();
        let room = usize::from(self.input.octet()) * ROOM_STEP;
        match call % 8 {
            0..=2 => self.payload(room),
            3 => self.hole(room),
            4 => self.noise(room),
            5 => self.packet(room),
            6 => {
                let octet = self.input.octet();
                self.encoder.asked(match octet {
                    0..=0x7f => RateRequest::Mode(octet),
                    _ => RateRequest::Loss(octet),
                });
            }
            _ => {
                self.decoder.reset();
                self.encoder.reset();
            }
        }
    }

    fn payload(&mut self, room: usize) {
        let len = self.input.count() % 1_024;
        let payload = self.input.take(len);
        let stated = self.decoder.inspect(payload);
        let decoded = self.decoder.decode(payload, &mut self.out[..room]);
        let fits = stated.is_ok_and(|stated| stated.samples <= room);
        assert_eq!(decoded.ok(), stated.ok().map(|stated| stated.samples).filter(|_| fits));
        self.tally.decoded += u64::from(fits);
        self.written(decoded.unwrap_or(0));
    }

    /// The payload after the hole is read where a payload call next in the
    /// input has its own.
    fn hole(&mut self, room: usize) {
        let samples = match self.input.count() {
            0xffff => usize::MAX,
            count => count % 2_048,
        };
        let next = match usize::from(self.input.octet()) {
            0 => None,
            len => Some(Bytes(self.input.0.get(4..).unwrap_or_default()).take(len)),
        };
        let filled = self.decoder.lost(samples, next, &mut self.out[..room]);
        assert!(filled <= samples.min(room).min(self.most), "{filled} of {samples} in {room}");
        self.tally.concealed += u64::from(filled > 0);
        self.written(filled);
    }

    fn noise(&mut self, room: usize) {
        let samples = self.input.count();
        let filled = self.decoder.noise(samples, &mut self.out[..room]);
        assert!(filled <= samples.min(room), "{filled} of {samples} in {room}");
        self.tally.noise += u64::from(filled > 0);
        self.written(filled);
    }

    fn written(&mut self, samples: usize) {
        assert!(self.out[samples..].iter().all(|s| *s == UNTOUCHED), "past the {samples} written");
        self.out[..samples].fill(UNTOUCHED);
    }

    /// Samples of two octets each, or the two ends of the range by their
    /// lowest bit.
    fn packet(&mut self, room: usize) {
        let (frames, extreme) = (self.input.octet(), self.input.octet() % 2 == 1);
        let odd = usize::from(frames >= 0xf0);
        let len = (usize::from(frames % 16) * self.encoder.frame().max(40) + odd).min(ROOM);
        let (pairs, _) = self.input.take(len * 2).as_chunks();
        let pcm: Vec<i16> = pairs
            .iter()
            .map(|pair| match i16::from_le_bytes(*pair) {
                sample if !extreme => sample,
                sample if sample & 1 == 0 => i16::MIN,
                _ => i16::MAX,
            })
            .collect();
        let mut payload = [0; ROOM];
        if let Ok(octets) = self.encoder.encode(&pcm, &mut payload[..room]) {
            assert!(octets <= pcm.len(), "{octets} octets of {} samples", pcm.len());
            self.tally.encoded += u64::from(octets > 0);
            let stated = self.decoder.inspect(&payload[..octets]);
            assert!(octets == 0 || stated.is_ok_and(|stated| stated.samples == pcm.len()));
        }
    }
}
