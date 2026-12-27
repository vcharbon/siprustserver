//! The sending side: a stream that plays scripts as RTP packets with their
//! deadlines, and its RTCP reports.
//!
//! The stream's timeline counts ticks of the media clock from the owner's
//! origin, and each packet's timestamp is its numbering's first timestamp
//! advanced by the ticks since the numbering began: the timestamp follows
//! elapsed time across a silence, a hold, an event and the time between two
//! plays (RFC 3550 §5.1). The marker is set on an audio packet that does not
//! follow the previous audio packet without a gap, the first of a talkspurt
//! (RFC 3551 §4.1); audio after an event starts a talkspurt. The sequence
//! number steps by one per packet, events and their repeated finals
//! included (RFC 4733 §2.5.1.6). The SSRC, the first sequence number and the
//! first timestamp of a numbering are drawn from the stream's seed; a
//! restart draws the next numbering, with another SSRC. A packet due while
//! the stream withholds (a sending direction its session closed, RFC 3264
//! §5.1) is not written: its time passes, no sequence number is taken, and
//! the next audio packet sent starts a talkspurt. A script breaks these on
//! purpose where it says so: a leap under one SSRC, a marker stated, a
//! numbering taken up from another stream.

use std::collections::VecDeque;
use std::time::Duration;

use rtp_wire::rtcp::ReportBlock;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp, WriteError, FIXED_HEADER_LEN};

use crate::clock::{instant_of, ticks_ceil, ticks_floor};
use crate::config::{ConfigError, Settings, StreamConfig};
use crate::draws::Draws;
use crate::event_out::EventOut;
use crate::numbering::Numbering;
use crate::reports::Reports;
use crate::script::{Script, Verb};

/// One play of a stream; a later play replaces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayId(u64);

/// An RTP packet due at `at`, its bytes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub at: Duration,
    pub bytes: Vec<u8>,
}

/// What a play does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtpStep {
    /// This packet is due now, or was due earlier: send it, then ask again.
    Send(Packet),
    /// Nothing is due before this instant.
    Wait(Duration),
    /// Held: nothing is due until the stream is resumed.
    Held,
    /// The play is over: its script ended, a later play replaced it, or the
    /// stream stopped.
    Done,
    /// The packet due could not be written; the play moved past it.
    Unwritable(WriteError),
    /// A packet was due while the stream withholds: the play moved past it
    /// and sent nothing.
    Withheld,
}

/// What the stream's RTCP does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpStep {
    /// This compound packet is due now: send it, then ask again.
    Send(Vec<u8>),
    /// Nothing is due before this instant.
    Wait(Duration),
    /// The stream sends no RTCP: none configured, or it stopped.
    Off,
    /// The report due could not be written; the schedule moved past it.
    Unwritable(WriteError),
}

/// The verb being played.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Active {
    Idle,
    Say { samples: Vec<i16>, at: usize },
    Event(EventOut),
    Held,
}

/// One sending stream: its numbering, the script left of its play, and
/// where its timeline stands: the tick the next frame is due at, past the
/// silences taken, and the tick the last frame sent ends at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    settings: Settings,
    draws: Draws,
    numbering: Numbering,
    verbs: VecDeque<Verb>,
    active: Active,
    next_tick: u64,
    frame_end: u64,
    audio_until: Option<u64>,
    ends_at: u64,
    play: PlayId,
    reports: Option<Reports>,
    stopped: bool,
    withheld: bool,
    /// Its numbering opens as its configuration states, and no play said
    /// anything yet.
    unopened: bool,
    /// The marker stated for the next audio packet sent.
    marker: Option<bool>,
    /// Where the latest play's first packet stands, once it is known.
    began: Option<Began>,
    /// The instant the latest play started at.
    started: Duration,
}

/// The numbering the first packet of a play's script carries, sent or
/// withheld, and how long after the play was started it is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Began {
    pub ssrc: Ssrc,
    pub seq: Seq,
    pub timestamp: Timestamp,
    pub after: Duration,
}

impl Stream {
    /// A stream started at `start`, its first numbering drawn from `seed`
    /// but for the opening `config` states, with no play yet; its first report is due one interval after `start`.
    pub fn new(config: StreamConfig, seed: u64, start: Duration) -> Result<Self, ConfigError> {
        let opening = config.opening;
        let unopened = opening.is_some();
        let settings = config.checked()?;
        let mut draws = Draws::new(seed);
        let tick = ticks_ceil(start);
        let drawn = Numbering::drawn(&mut draws, tick, None);
        let numbering = opening.into_iter().fold(drawn, Numbering::opening_at);
        let reports = settings
            .reports
            .clone()
            .map(|r| Reports::new(r.interval, r.cname, r.limit, settings.ntp_base, start));
        Ok(Self {
            settings,
            draws,
            numbering,
            verbs: VecDeque::new(),
            active: Active::Idle,
            next_tick: tick,
            frame_end: tick,
            audio_until: None,
            ends_at: tick,
            play: PlayId(0),
            reports,
            stopped: false,
            withheld: false,
            unopened,
            marker: None,
            began: None,
            started: start,
        })
    }

    /// Withhold every packet due from now on, or send them again: the
    /// timeline goes on either way.
    pub fn withhold(&mut self, withheld: bool) {
        self.withheld = withheld;
    }

    /// The SSRC of the current numbering.
    pub const fn ssrc(&self) -> Ssrc {
        self.numbering.ssrc()
    }

    /// Its current numbering, as it stands.
    pub const fn numbering(&self) -> &Numbering {
        &self.numbering
    }

    /// Where the first packet of `play`'s script stands, once the play got to
    /// it: past the finals of an event it cut short, and past what its script
    /// opens with; `None` before, and for any play but the latest.
    pub fn began(&self, play: PlayId) -> Option<Began> {
        self.began.filter(|_| play == self.play)
    }

    /// [`play`](Self::play), but where `now` passed the end of the last
    /// frame sent, an audio one, by less than a packet time the script
    /// starts at that end, so that the audio goes on without a gap.
    pub fn play_on(&mut self, script: Script, now: Duration) -> PlayId {
        let late = ticks_ceil(now).saturating_sub(self.frame_end);
        let spoke = self.audio_until == Some(self.frame_end);
        let seamless = spoke && late > 0 && late < u64::from(self.settings.frame_ticks);
        self.play(script, if seamless { instant_of(self.frame_end) } else { now })
    }

    /// Start playing `script` at `now`, in place of what is left of the play
    /// before. An event that play was sending is ended first by its three
    /// finals with the E bit, the first due at `now`, stating how long it
    /// lasted (RFC 4733 §2.5.1.2). The first packet is due at `now`, or at
    /// the end of the previous packet's frame when that is later: a silence
    /// of the play before is not waited out.
    pub fn play(&mut self, script: Script, now: Duration) -> PlayId {
        self.play = PlayId(self.play.0.wrapping_add(1));
        self.verbs = script.into_verbs().into();
        self.began = None;
        self.started = now;
        self.next_tick = self.frame_end.max(ticks_ceil(now));
        if self.unopened {
            self.numbering.starts_at(self.next_tick);
            self.unopened = self.verbs.is_empty();
        }
        self.ends_at = ticks_floor(now);
        let ending_event = match &mut self.active {
            Active::Event(out) => out.cut(ticks_floor(now)),
            Active::Idle | Active::Say { .. } | Active::Held => false,
        };
        if !ending_event {
            self.load_next();
        }
        self.play
    }

    /// Resume a held play at `now`; false when the play is not held.
    pub fn resume(&mut self, now: Duration) -> bool {
        if self.active != Active::Held {
            return false;
        }
        self.next_tick = self.next_tick.max(ticks_ceil(now));
        self.ends_at = self.next_tick;
        self.active = Active::Idle;
        self.load_next();
        true
    }

    /// Stop the stream: every play is over and no RTCP is due.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.verbs.clear();
        self.active = Active::Idle;
    }

    /// What play `play` does at `now`.
    pub fn next_rtp(&mut self, now: Duration, play: PlayId) -> RtpStep {
        if self.stopped || play != self.play {
            return RtpStep::Done;
        }
        let now_tick = ticks_floor(now);
        match self.active {
            Active::Idle if now_tick >= self.ends_at => return RtpStep::Done,
            Active::Idle => return RtpStep::Wait(instant_of(self.ends_at)),
            Active::Held => return RtpStep::Held,
            Active::Say { .. } | Active::Event(_) => {}
        }
        let due = match &self.active {
            Active::Event(out) => out.due().unwrap_or(self.next_tick),
            Active::Say { .. } | Active::Idle | Active::Held => self.next_tick,
        };
        if due > now_tick {
            return RtpStep::Wait(instant_of(due));
        }
        let audio_until = self.audio_until;
        let (payload_type, marker, timestamp_tick, payload, advance) = match &mut self.active {
            Active::Say { samples, at } => {
                let frame = usize::try_from(self.settings.frame_ticks).unwrap_or(usize::MAX);
                let end = at.saturating_add(frame).min(samples.len());
                let codec = self.settings.codec;
                let payload = codec.encode(samples.get(*at..end).unwrap_or_default());
                *at = end;
                let marker = self.marker.unwrap_or(self.audio_until != Some(due));
                let advance = u64::try_from(codec.samples_of(payload.len())).unwrap_or(u64::MAX);
                self.audio_until = Some(due.saturating_add(advance));
                (self.settings.codec_type, marker, due, payload, advance)
            }
            Active::Event(out) => {
                let Some(packet) = out.next() else {
                    self.load_next();
                    return RtpStep::Wait(instant_of(self.next_tick));
                };
                let payload = match packet.block.to_bytes() {
                    Ok(block) => block.to_vec(),
                    Err(e) => return self.skip_unwritable(due, e),
                };
                let advance = u64::from(self.settings.frame_ticks);
                (self.settings.event_type, packet.marker, packet.segment_tick, payload, advance)
            }
            Active::Idle | Active::Held => return RtpStep::Done,
        };
        if self.withheld {
            self.audio_until = audio_until;
            self.frame_sent(due, advance);
            self.ends_at = due;
            if self.verb_finished() {
                self.load_next();
            }
            return RtpStep::Withheld;
        }
        let written = self.packet(payload_type, marker, timestamp_tick, &payload);
        if payload_type == self.settings.codec_type {
            self.marker = None;
        }
        self.frame_sent(due, advance);
        self.ends_at = due;
        if self.verb_finished() {
            self.load_next();
        }
        match written {
            Ok(bytes) => RtpStep::Send(Packet { at: instant_of(due), bytes }),
            Err(e) => RtpStep::Unwritable(e),
        }
    }

    /// The instant the next report is due; `None` when the stream sends no
    /// RTCP. Its owner takes the report blocks, whose interval the taking
    /// ends, only once a report is due.
    pub fn report_due(&self) -> Option<Duration> {
        self.reports.as_ref().filter(|r| !self.stopped && !r.exhausted()).map(Reports::next_at)
    }

    /// What the stream's RTCP does at `now`; a report due carries `blocks`.
    pub fn next_rtcp(&mut self, now: Duration, blocks: &[ReportBlock]) -> RtcpStep {
        if self.stopped {
            return RtcpStep::Off;
        }
        let Some(reports) = self.reports.as_mut().filter(|r| !r.exhausted()) else {
            return RtcpStep::Off;
        };
        if now < reports.next_at() {
            return RtcpStep::Wait(reports.next_at());
        }
        match reports.report(now, &self.numbering, blocks, false) {
            Ok(bytes) => RtcpStep::Send(bytes),
            Err(e) => RtcpStep::Unwritable(e),
        }
    }

    /// The report [`Stream::next_rtcp`] gave was sent: it counts toward the
    /// limit, where one is set. A report its owner could not send does not.
    pub fn report_sent(&mut self) {
        if let Some(reports) = self.reports.as_mut() {
            reports.sent();
        }
    }

    /// Stop the stream at `now` and, when it sends RTCP, its last report
    /// with `blocks` and a BYE of its SSRC (RFC 3550 §6.6).
    pub fn goodbye(&mut self, now: Duration, blocks: &[ReportBlock]) -> RtcpStep {
        let was_stopped = self.stopped;
        self.stop();
        let Some(reports) = self.reports.as_mut().filter(|_| !was_stopped) else {
            return RtcpStep::Off;
        };
        match reports.report(now, &self.numbering, blocks, true) {
            Ok(bytes) => RtcpStep::Send(bytes),
            Err(e) => RtcpStep::Unwritable(e),
        }
    }

    /// The packet of this header's fields and `payload` in the current
    /// numbering, its sequence number taken and counted.
    fn packet(
        &mut self,
        payload_type: PayloadType,
        marker: bool,
        timestamp_tick: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, WriteError> {
        if let Some(reports) = &mut self.reports {
            reports.note_rtp();
        }
        let header = RtpHeader {
            marker,
            payload_type,
            seq: self.numbering.take_seq(payload.len()),
            timestamp: self.numbering.timestamp_at(timestamp_tick),
            ssrc: self.numbering.ssrc(),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        let mut bytes = vec![0; FIXED_HEADER_LEN.saturating_add(payload.len())];
        let written = header.write(payload, &mut bytes)?;
        bytes.truncate(written);
        Ok(bytes)
    }

    /// The step past a packet that cannot be written, due at `due`.
    fn skip_unwritable(&mut self, due: u64, error: WriteError) -> RtpStep {
        self.frame_sent(due, u64::from(self.settings.frame_ticks));
        if self.verb_finished() {
            self.load_next();
        }
        RtpStep::Unwritable(error)
    }

    /// The frame due at `due` went, `advance` ticks long: the next one is
    /// due at its end.
    fn frame_sent(&mut self, due: u64, advance: u64) {
        self.next_tick = due.saturating_add(advance);
        self.frame_end = self.next_tick;
    }

    /// Whether the active verb has sent all it has.
    fn verb_finished(&self) -> bool {
        match &self.active {
            Active::Say { samples, at } => *at >= samples.len(),
            Active::Event(out) => out.finished(),
            Active::Idle | Active::Held => true,
        }
    }

    /// The next verb that sends or holds made active, the silences and
    /// restarts before it taken on the way; idle when none is left.
    fn load_next(&mut self) {
        self.active = Active::Idle;
        for _ in 0..self.verbs.len() {
            let Some(verb) = self.verbs.pop_front() else {
                return;
            };
            match verb {
                Verb::Say(samples) if samples.is_empty() => {}
                Verb::Say(samples) => {
                    self.begin();
                    self.active = Active::Say { samples, at: 0 };
                    return;
                }
                Verb::Silence(length) => {
                    self.next_tick = self.next_tick.saturating_add(ticks_floor(length));
                    self.ends_at = self.next_tick;
                }
                Verb::Event(tone) => {
                    self.begin();
                    let out = EventOut::start(tone, self.next_tick, self.settings.frame_ticks);
                    self.active = Active::Event(out);
                    return;
                }
                Verb::Hold => {
                    self.active = Active::Held;
                    return;
                }
                Verb::Restart => {
                    let replaced = Some(self.numbering.ssrc());
                    let drawn = Numbering::drawn(&mut self.draws, self.next_tick, replaced);
                    self.renumber(drawn);
                }
                Verb::Number(numbering) => self.renumber(numbering),
                Verb::Leap { ticks, numbers } => self.numbering.leap(ticks, numbers),
                Verb::Marker(marker) => self.marker = Some(marker),
            }
        }
    }

    /// The next packet due is the play's first, unless one was before it.
    fn begin(&mut self) {
        let timestamp = self.numbering.timestamp_at(self.next_tick);
        let (ssrc, seq) = (self.numbering.ssrc(), self.numbering.next_seq());
        let after = instant_of(self.next_tick).saturating_sub(self.started);
        self.began.get_or_insert(Began { ssrc, seq, timestamp, after });
    }

    /// The stream goes on in `numbering`: under another SSRC its audio
    /// starts a talkspurt and its reports a count of their own.
    fn renumber(&mut self, numbering: Numbering) {
        if numbering.ssrc() != self.numbering.ssrc() {
            self.audio_until = None;
            if let Some(reports) = &mut self.reports {
                reports.restarted();
            }
        }
        self.numbering = numbering;
    }
}
