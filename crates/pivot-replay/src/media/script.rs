//! A stream's shape as the player's script, from its first packet: each
//! talkspurt said with synthetic audio for as long as it lasted, each gap
//! silent, each telephone event sent at its instant. A talkspurt lasts from
//! its first packet to one packet time past its last. A record keeps no
//! event's digit or duration: an event is the digit the case states, else
//! [`EVENT_DIGIT`], at volume [`EVENT_VOLUME`], lasting its packets but the three finals of its end
//! (RFC 4733 §2.5.1.4), one packet time at least.

use std::time::Duration;

use media_harness::player::{Codec, Script, ToneEvent, Verb};
use pivot_schema::media::{MediaStream, StreamEvent};
use rtp_player_core::{RtpStep, Stream, StreamConfig};
use rtp_trace::Seen;

/// The digit an event plays where its case states none (RFC 4733 §3.2).
pub const EVENT_DIGIT: u8 = 1;

/// The payload type every endpoint sends its events on, whatever the
/// descriptions bind.
pub const EVENT_PAYLOAD_TYPE: u8 = media_harness::player::EVENT_PAYLOAD_NUMBER;

/// The volume every event of a shape plays at: −10 dBm0 (RFC 4733 §2.3.4).
pub const EVENT_VOLUME: u8 = 10;

/// The end packets an event closes with (RFC 4733 §2.5.1.4).
const EVENT_FINALS: u64 = 3;

/// The samples of one millisecond at 8 kHz.
const SAMPLES_PER_MS: u64 = 8;

/// The script that plays `stream` at `ptime_ms`, saying `voice` over and
/// over in its talkspurts.
pub fn script(stream: &MediaStream, ptime_ms: u16, voice: &[i16]) -> Script {
    let ptime_us = u64::from(ptime_ms).saturating_mul(1000);
    let mut writer = Writer { script: Script::new(), at_us: 0, voice, said: 0, ptime_us };
    let mut events: Vec<&StreamEvent> = stream.telephone_events.iter().collect();
    events.sort_by_key(|event| event.at_us);
    let mut events = events.into_iter().peekable();
    for spurt in &stream.talkspurts {
        let end_us = spurt.until_us.saturating_add(ptime_us);
        writer.until(spurt.from_us, false, &mut events);
        writer.until(end_us, true, &mut events);
    }
    for event in events {
        writer.pause(event.at_us);
        writer.event(event);
    }
    writer.script
}

/// An event a script plays: its start in ticks after the script's first
/// packet, and its digit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Planned {
    pub after: u32,
    pub digit: u8,
}

impl Planned {
    /// Its start in ms after the script's first packet.
    pub fn after_ms(self) -> u64 {
        u64::from(self.after) / SAMPLES_PER_MS
    }
}

/// Each event the script of `stream` at `ptime_ms` in `codec` plays, in the order it
/// plays them, as a player of its own plays them: what the rig generated,
/// never read off a packet.
pub fn events(stream: &MediaStream, ptime_ms: u16, codec: Codec) -> Vec<Planned> {
    let script = script(stream, ptime_ms, &[0]);
    let digits: Vec<u8> = script
        .verbs()
        .iter()
        .filter_map(|verb| match verb {
            Verb::Event(tone) => Some(tone.event()),
            _ => None,
        })
        .collect();
    let config = StreamConfig { ptime_ms, codec, ..StreamConfig::default() };
    let Some(mut player) =
        (!digits.is_empty()).then(|| Stream::new(config, 0, Duration::ZERO).ok()).flatten()
    else {
        return Vec::new();
    };
    let play = player.play(script, Duration::ZERO);
    let mut now = Duration::ZERO;
    let mut starts = Vec::new();
    loop {
        match player.next_rtp(now, play) {
            RtpStep::Wait(until) => now = until,
            RtpStep::Send(packet) => starts.extend(event_start(&packet.bytes)),
            RtpStep::Withheld | RtpStep::Unwritable(_) => {}
            RtpStep::Held | RtpStep::Done => break,
        }
    }
    let Some(first) = player.began(play) else { return Vec::new() };
    let after = starts.into_iter().map(|start| start.wrapping_sub(first.timestamp.get()));
    after.zip(digits).map(|(after, digit)| Planned { after, digit }).collect()
}

/// The timestamp of `packet`, where it is the first of an event: the only
/// one marked (RFC 4733 §2.3).
fn event_start(packet: &[u8]) -> Option<u32> {
    let seen = Seen::read(packet)?;
    let rtp = seen.rtp()?;
    let first = rtp.marker && rtp.payload_type.get() == EVENT_PAYLOAD_TYPE;
    first.then(|| rtp.timestamp.get())
}

/// The script as it is written, up to its instant `at_us` after the
/// stream's first packet.
struct Writer<'v> {
    script: Script,
    at_us: u64,
    voice: &'v [i16],
    /// Samples of the voice said so far: where the next say goes on.
    said: usize,
    ptime_us: u64,
}

impl Writer<'_> {
    /// The script up to `end_us`, saying audio (`talking`) or silent, each
    /// event of `events` before it sent at its instant.
    fn until<'e>(
        &mut self,
        end_us: u64,
        talking: bool,
        events: &mut std::iter::Peekable<impl Iterator<Item = &'e StreamEvent>>,
    ) {
        while let Some(event) = events.next_if(|event| event.at_us < end_us) {
            self.fill(event.at_us, talking);
            self.event(event);
        }
        self.fill(end_us, talking);
    }

    /// Audio or silence from now to `end_us`.
    fn fill(&mut self, end_us: u64, talking: bool) {
        if talking {
            self.say(end_us);
        } else {
            self.pause(end_us);
        }
    }

    /// Silence from now to `end_us`.
    fn pause(&mut self, end_us: u64) {
        let gap = end_us.saturating_sub(self.at_us);
        if gap > 0 {
            self.push(Verb::Silence(Duration::from_micros(gap)));
            self.at_us = end_us;
        }
    }

    /// The voice from now to `end_us`, going on where it was left.
    fn say(&mut self, end_us: u64) {
        let span_us = end_us.saturating_sub(self.at_us);
        let count = usize::try_from(span_us.saturating_mul(SAMPLES_PER_MS) / 1000).unwrap_or(0);
        if count == 0 || self.voice.is_empty() {
            return;
        }
        let samples: Vec<i16> = self
            .voice
            .iter()
            .copied()
            .cycle()
            .skip(self.said % self.voice.len())
            .take(count)
            .collect();
        self.said = self.said.saturating_add(count);
        self.push(Verb::Say(samples));
        self.at_us = end_us;
    }

    /// `event` from now, lasting its packets but its finals.
    fn event(&mut self, event: &StreamEvent) {
        let packets = event.packets.saturating_sub(EVENT_FINALS).max(1);
        let lasts = Duration::from_micros(packets.saturating_mul(self.ptime_us));
        if let Ok(tone) = ToneEvent::new(event.digit.unwrap_or(EVENT_DIGIT), lasts, EVENT_VOLUME) {
            self.push(Verb::Event(tone));
            self.at_us = self.at_us.saturating_add(u64::try_from(lasts.as_micros()).unwrap_or(0));
        }
    }

    fn push(&mut self, verb: Verb) {
        let script = std::mem::take(&mut self.script);
        self.script = script.then(verb);
    }
}

#[cfg(test)]
#[path = "script_tests.rs"]
mod tests;
