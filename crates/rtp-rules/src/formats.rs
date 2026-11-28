//! What a payload type is to the rules: its clock rate, and whether it
//! carries RFC 4733 telephone events.

use std::collections::BTreeMap;

use rtp_wire::PayloadType;

/// The RTP clock rate of each static payload type of RFC 3551 §6 (Tables 4
/// and 5) that states one.
const STATIC_RATES: [(u8, u32); 24] = [
    (0, 8000),
    (3, 8000),
    (4, 8000),
    (5, 8000),
    (6, 16000),
    (7, 8000),
    (8, 8000),
    (9, 8000),
    (10, 44100),
    (11, 44100),
    (12, 8000),
    (13, 8000),
    (14, 90000),
    (15, 8000),
    (16, 11025),
    (17, 22050),
    (18, 8000),
    (25, 90000),
    (26, 90000),
    (28, 90000),
    (31, 90000),
    (32, 90000),
    (33, 90000),
    (34, 90000),
];

/// What a payload type carries, as the rules inside a flow tell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// Audio or video.
    Media,
    /// RFC 4733 telephone events.
    TelephoneEvent,
    /// RFC 3389 comfort noise: silence, as RFC 3551 §4.1 reads a
    /// talkspurt.
    ComfortNoise,
}

/// The static payload type of comfort noise (RFC 3389 §5, RFC 3551 §6).
const COMFORT_NOISE: u8 = 13;

/// One payload type's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    /// Ticks per second of its timestamp.
    pub clock_rate: u32,
    pub carried: Carried,
}

/// The formats a check reads payload types by: the static ones of RFC 3551
/// §6, and those a caller binds (the session's `rtpmap`s). A payload type
/// of no known format is judged by no rule that needs its clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Formats {
    bound: BTreeMap<PayloadType, Format>,
}

impl Default for Formats {
    fn default() -> Self {
        Self::rfc3551()
    }
}

impl Formats {
    /// The static payload types of RFC 3551 §6.
    pub fn rfc3551() -> Self {
        let bound = STATIC_RATES
            .iter()
            .filter_map(|(number, rate)| {
                let carried =
                    if *number == COMFORT_NOISE { Carried::ComfortNoise } else { Carried::Media };
                let format = Format { clock_rate: *rate, carried };
                PayloadType::new(*number).map(|pt| (pt, format))
            })
            .collect();
        Self { bound }
    }

    /// These formats with `payload_type` bound to `format`, in place of any
    /// earlier binding.
    pub fn bind(mut self, payload_type: PayloadType, format: Format) -> Self {
        self.bound.insert(payload_type, format);
        self
    }

    /// These formats with `payload_type` carrying telephone events at
    /// `clock_rate` (RFC 4733 §7.1.1).
    pub fn with_telephone_event(self, payload_type: PayloadType, clock_rate: u32) -> Self {
        self.bind(payload_type, Format { clock_rate, carried: Carried::TelephoneEvent })
    }

    /// The format of `payload_type`, when known.
    pub fn of(&self, payload_type: PayloadType) -> Option<Format> {
        self.bound.get(&payload_type).copied()
    }
}
