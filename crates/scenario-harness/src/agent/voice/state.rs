//! A voice's state: the descriptions it states and takes, what it says, and
//! the calls it took part in, each with what it said, what the test did to
//! it and what it heard from when.

use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::{Heard, PTIME};
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::first_audio_stream;
use tokio::time::Instant;

/// The far party's description of a stream: where it receives RTP and which
/// way it lets media flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Far {
    pub(super) rtp: Option<SocketAddr>,
    pub(super) direction: SdpDirection,
}

impl Far {
    /// The first audio stream `body` describes, `None` when it describes none.
    pub(super) fn of(body: &[u8]) -> Option<Self> {
        first_audio_stream(body).map(|s| Self { rtp: s.rtp, direction: s.direction })
    }
}

/// What a voice heard up to an instant: the samples, the events and the
/// datagrams, so what came after is judged on its own.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Mark {
    pub(super) samples: usize,
    pub(super) events: usize,
    pub(super) packets: u64,
}

impl Mark {
    pub(super) fn of(heard: &Heard) -> Self {
        Self { samples: heard.pcm.len(), events: heard.events.len(), packets: heard.packets }
    }
}

/// One span a voice said a clip over: from its start to its end, `None`
/// while it goes on.
#[derive(Debug, Clone, Copy)]
pub(super) struct Said {
    pub(super) clip: ClipName,
    from: Instant,
    until: Option<Instant>,
}

impl Said {
    /// How long the span lasted, up to now while it goes on.
    pub(super) fn length(&self) -> Duration {
        self.length_until(None)
    }

    /// How much audio the span said up to `cut`, or wholly without one: a
    /// packet time per frame sent, one at its start and one each packet time
    /// after, the one at `cut` included and none at its stop.
    pub(super) fn length_until(&self, cut: Option<Instant>) -> Duration {
        let stopped = self.until.filter(|until| cut.is_none_or(|cut| *until <= cut));
        let until = stopped.or(cut).unwrap_or_else(Instant::now);
        let lasted = until.saturating_duration_since(self.from).as_micros();
        let frame = PTIME.as_micros().max(1);
        let frames = match stopped {
            Some(_) => lasted.div_ceil(frame),
            None => (lasted / frame).saturating_add(1),
        };
        let frames = u32::try_from(frames).unwrap_or(u32::MAX);
        if until < self.from {
            return Duration::ZERO;
        }
        PTIME.saturating_mul(frames)
    }
}

/// One call a voice took part in: its Call-ID, what the voice had heard when
/// it began, the spans it said a clip over, the time telephone events took
/// from them, the far party's description last in force, whether the test
/// silenced the voice or held the call at some point of it, whether the
/// test declared what the voice hears in it unjudged, and when the voice
/// hung it up, with what it had heard by then. What it heard in the call runs to the beginning of its next
/// call.
#[derive(Debug)]
pub(super) struct CallSpan {
    pub(super) call_id: String,
    pub(super) from: Mark,
    pub(super) said: Vec<Said>,
    pub(super) events: Duration,
    pub(super) far: Option<Far>,
    pub(super) silenced: bool,
    pub(super) held: bool,
    pub(super) unjudged: bool,
    pub(super) hung_up: Option<(Instant, Mark)>,
}

/// What a voice did in one of its calls, as the listener judgement reads
/// it: how long it said each clip, events taken out, the far party's
/// description last in force, and what the test did to it in the call.
#[derive(Debug, Clone, Default)]
pub(super) struct Spoken {
    pub(super) said: Vec<(ClipName, Duration)>,
    pub(super) far: Option<FarStated>,
    pub(super) silenced: bool,
    pub(super) held: bool,
    pub(super) unjudged: bool,
}

/// What the far party's description in force states: its direction, or
/// that it states no address.
#[derive(Debug, Clone, Copy)]
pub(super) enum FarStated {
    Direction(SdpDirection),
    NoAddress,
}

/// A voice's state: what it says, the directions in force and stated, the
/// far party's description in force and the one it answers next, whether
/// the answer it wrote and has not sent yet closes its sending, and the
/// calls it took part in, the last its current one unless it ended.
#[derive(Debug)]
pub(super) struct State {
    pub(super) saying: Option<ClipName>,
    pub(super) wish: SdpDirection,
    pub(super) own: Option<SdpDirection>,
    pub(super) offered_with: Option<(SdpDirection, Mark)>,
    pub(super) stated: SdpDirection,
    pub(super) to_answer: Option<Far>,
    pub(super) answering_closed: bool,
    pub(super) far: Option<Far>,
    pub(super) calls: Vec<CallSpan>,
    pub(super) ended: bool,
    pub(super) written: Option<String>,
    pub(super) version: u64,
    pub(super) mark: Mark,
    pub(super) sending: Option<(SocketAddr, ClipName)>,
}

impl State {
    /// A voice that says `clip`, wishes to send and receive, and took part
    /// in no call yet.
    pub(super) fn new(clip: ClipName) -> Self {
        Self {
            saying: Some(clip),
            wish: SdpDirection::SendRecv,
            own: None,
            offered_with: None,
            stated: SdpDirection::SendRecv,
            to_answer: None,
            answering_closed: false,
            far: None,
            calls: Vec::new(),
            ended: false,
            written: None,
            version: 0,
            mark: Mark::default(),
            sending: None,
        }
    }

    /// The voice takes part in `call_id`'s call: a call other than its
    /// current one begins with nothing in force, what the voice heard from
    /// `from` on its own.
    pub(super) fn join(&mut self, call_id: &str, from: Mark) {
        let current = self.calls.last().is_some_and(|c| c.call_id == call_id);
        if current && !self.ended {
            return;
        }
        self.calls.push(CallSpan {
            call_id: call_id.to_string(),
            from,
            said: Vec::new(),
            events: Duration::ZERO,
            far: None,
            silenced: false,
            held: false,
            unjudged: false,
            hung_up: None,
        });
        self.ended = false;
        self.note_intent();
        self.answering_closed = false;
        self.own = None;
        self.far = None;
    }

    /// The current call, unless it ended, notes what the test asks of the
    /// voice now: silent when it says nothing or wishes not to send, holding
    /// when it wishes not to receive.
    pub(super) fn note_intent(&mut self) {
        let silenced = self.saying.is_none() || !sends(self.wish);
        let held = !receives(self.wish);
        if let Some(call) = self.calls.last_mut().filter(|_| !self.ended) {
            call.silenced |= silenced;
            call.held |= held;
        }
    }

    /// Whether the voice said a clip in its current call.
    pub(super) fn spoke(&self) -> bool {
        self.calls.last().is_some_and(|c| !c.said.is_empty())
    }

    /// The voice says `clip` from now in its current call, the span it said
    /// before ended.
    pub(super) fn begin_saying(&mut self, clip: ClipName) {
        self.end_saying();
        if let Some(call) = self.calls.last_mut() {
            call.said.push(Said { clip, from: Instant::now(), until: None });
        }
    }

    /// The span the voice says a clip over ends now.
    pub(super) fn end_saying(&mut self) {
        let open = self.calls.last_mut().and_then(|c| c.said.last_mut());
        if let Some(said) = open.filter(|s| s.until.is_none()) {
            said.until = Some(Instant::now());
        }
    }

    /// The far party's description `far` is in force in the current call.
    pub(super) fn put_in_force(&mut self, far: Far) {
        self.far = Some(far);
        if let Some(call) = self.calls.last_mut() {
            call.far = Some(far);
        }
    }
}

/// Whether `direction` lets its author send.
pub(super) fn sends(direction: SdpDirection) -> bool {
    matches!(direction, SdpDirection::SendRecv | SdpDirection::SendOnly)
}

/// Whether `direction` lets its author receive.
pub(super) fn receives(direction: SdpDirection) -> bool {
    matches!(direction, SdpDirection::SendRecv | SdpDirection::RecvOnly)
}
