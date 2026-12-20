//! A stream's script: the verbs it plays in order, each with its own
//! duration on the media clock.

use std::time::Duration;

use rtp_wire::MAX_VOLUME;

use crate::clock::ticks_floor;
use crate::numbering::Numbering;

/// One step of a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verb {
    /// Send these samples, one packet per packet time, the last one shorter
    /// when the samples do not fill it.
    Say(Vec<i16>),
    /// Send nothing for this long; the timeline moves on.
    Silence(Duration),
    /// Send this telephone event (RFC 4733).
    Event(ToneEvent),
    /// Send nothing until the stream is resumed.
    Hold,
    /// Start a new numbering: a new SSRC, sequence and timestamp.
    Restart,
    /// Go on in this numbering, another stream's or one this stream left
    /// before: its timestamp follows the time since, on the one clock both
    /// count from.
    Number(Numbering),
    /// Leap in the numbering: the timestamp moved by `ticks` of the media
    /// clock and the sequence number by `numbers`, either way, under the
    /// same SSRC.
    Leap { ticks: i64, numbers: i16 },
    /// Set the next audio packet's marker to this, whatever the talkspurt
    /// asks.
    Marker(bool),
}

/// A telephone event to send (RFC 4733 §2.3): its code (0 to 15 the DTMF
/// digits, §3.2), its duration in media clock ticks, at least one, and its
/// volume, 0 to 63, a larger value a quieter tone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToneEvent {
    event: u8,
    ticks: u32,
    volume: u8,
}

/// Why a verb cannot be played.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("an event lasting less than one tick of the media clock (RFC 4733 §2.3.5)")]
    EventTooShort,
    #[error("an event lasting past 2^32 ticks of the media clock")]
    EventTooLong,
    #[error("a volume of {0}, past the 63 of its 6 bits (RFC 4733 §2.3.4)")]
    Volume(u8),
}

impl ToneEvent {
    /// The event `event` lasting `duration`, whole ticks of the media clock,
    /// at `volume`; refused when it lasts under one tick or its volume is
    /// past 63.
    pub fn new(event: u8, duration: Duration, volume: u8) -> Result<Self, ScriptError> {
        if volume > MAX_VOLUME {
            return Err(ScriptError::Volume(volume));
        }
        let ticks = u32::try_from(ticks_floor(duration)).map_err(|_| ScriptError::EventTooLong)?;
        if ticks == 0 {
            return Err(ScriptError::EventTooShort);
        }
        Ok(Self { event, ticks, volume })
    }

    pub const fn event(self) -> u8 {
        self.event
    }

    /// The duration in ticks of the media clock.
    pub const fn ticks(self) -> u32 {
        self.ticks
    }

    pub const fn volume(self) -> u8 {
        self.volume
    }
}

/// The verbs of one play, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Script {
    verbs: Vec<Verb>,
}

impl Script {
    /// The script of no verb: a play that ends at once.
    pub const fn new() -> Self {
        Self { verbs: Vec::new() }
    }

    /// The script that says `samples` and ends.
    pub fn say(samples: Vec<i16>) -> Self {
        Self::new().then(Verb::Say(samples))
    }

    /// This script, then `verb`.
    #[must_use]
    pub fn then(mut self, verb: Verb) -> Self {
        self.verbs.push(verb);
        self
    }

    pub fn verbs(&self) -> &[Verb] {
        &self.verbs
    }

    pub(crate) fn into_verbs(self) -> Vec<Verb> {
        self.verbs
    }
}
