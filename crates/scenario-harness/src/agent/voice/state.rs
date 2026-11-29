//! A voice's state: the descriptions it states and takes, what it says, and
//! the calls it took part in, each with the spans it said a clip over, the
//! spans the descriptions closed against the test's wish or the test held
//! it, and what it heard from when.

use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::Heard;
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::first_audio_stream;

use super::timeline::Timeline;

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

    /// What it states that lets its taker send nothing to it.
    fn stated(&self) -> FarStated {
        match self.rtp {
            Some(_) => FarStated::Direction(self.direction),
            None => FarStated::NoAddress,
        }
    }
}

/// What a voice heard up to an instant: the samples, the events and the
/// datagrams, and the packets of sources and the samples its player kept
/// no more past its bounds, so what came after is judged on its own.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Mark {
    pub(super) samples: usize,
    pub(super) events: usize,
    pub(super) packets: u64,
    pub(super) refused_sources: u64,
    pub(super) pcm_dropped: u64,
}

impl Mark {
    pub(super) fn of(heard: &Heard) -> Self {
        Self {
            samples: heard.pcm.len(),
            events: heard.events.len(),
            packets: heard.packets,
            refused_sources: heard.refused_sources,
            pcm_dropped: heard.pcm_dropped,
        }
    }
}

/// An instant of the run's recording: its clock, in milliseconds, and the
/// last stamp it issued, so an event recorded later is stamped above it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Moment {
    pub(super) ms: u64,
    pub(super) stamp: u64,
}

/// One span a voice said a clip over: from its start to its end, `None`
/// while it goes on. A frame its bind sent is the span's when its record
/// is stamped above the start and not above the end.
#[derive(Debug, Clone, Copy)]
pub(super) struct Said {
    pub(super) clip: ClipName,
    pub(super) from: Moment,
    pub(super) until: Option<Moment>,
}

impl Said {
    /// Whether the record stamped `stamp` falls in the span.
    pub(super) fn holds(&self, stamp: u64) -> bool {
        stamp > self.from.stamp && self.until.is_none_or(|until| stamp <= until.stamp)
    }

    /// How long the span lasted, up to `now_ms` while it goes on.
    pub(super) fn length(&self, now_ms: u64) -> Duration {
        let until = self.until.map_or(now_ms, |u| u.ms);
        Duration::from_millis(until.saturating_sub(self.from.ms))
    }
}

/// The tags of a voice's dialog, its own and the far party's, each once
/// known (RFC 3261 §12): its own from its first response to the INVITE, or
/// from its request, the far party's from the message that carried the
/// far party's description.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Tags {
    pub(super) local: Option<String>,
    pub(super) remote: Option<String>,
}

impl Tags {
    /// Whether a request whose From and To carry `tags` names this dialog:
    /// each tag known is one of them.
    pub(super) fn named_by(&self, tags: [Option<&str>; 2]) -> bool {
        [&self.local, &self.remote]
            .into_iter()
            .all(|tag| tag.as_deref().is_none_or(|tag| tags.contains(&Some(tag))))
    }
}

/// One call a voice took part in: its Call-ID and its dialog's tags,
/// whether a 2xx confirmed it, when it began and what the
/// voice had heard by then, the spans it said a clip over, the far party's
/// description last in force, the spans the descriptions in force closed
/// against the test's wish (the test let it speak, an exchange was in force,
/// and it could not send) with what closed it, the spans the test held the
/// call for it, whether the test let it speak when the call last changed,
/// whether the test declared what the voice hears in it unjudged, and when
/// the voice hung it up, with what it had heard by then. What it heard in
/// the call runs to the beginning of its next call.
#[derive(Debug, Clone)]
pub(super) struct CallSpan {
    pub(super) call_id: String,
    pub(super) tags: Tags,
    pub(super) confirmed: bool,
    pub(super) at: Moment,
    pub(super) from: Mark,
    pub(super) said: Vec<Said>,
    pub(super) far: Option<Far>,
    pub(super) closed: Timeline<FarStated>,
    pub(super) holding: Timeline<()>,
    pub(super) lets_speak: bool,
    pub(super) unjudged: bool,
    pub(super) hung_up: Option<(Moment, Mark)>,
}

/// What the far party's description in force states that lets the voice
/// send nothing: a direction, or no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FarStated {
    Direction(SdpDirection),
    NoAddress,
}

/// A BYE the voice's agent sent or took for a call the voice had not joined
/// yet: its Call-ID, the tags its From and To carry, when, and what the
/// voice had heard by then.
#[derive(Debug, Clone)]
pub(super) struct ByeSeen {
    pub(super) call_id: String,
    pub(super) tags: [Option<String>; 2],
    pub(super) at: Moment,
    pub(super) heard: Mark,
}

impl ByeSeen {
    /// Whether it ends the dialog `tags` name in `call_id`'s call.
    fn ends(&self, call_id: &str, tags: &Tags) -> bool {
        let [from, to] = &self.tags;
        self.call_id == call_id && tags.named_by([from.as_deref(), to.as_deref()])
    }
}

/// A voice's state: what it says, the directions in force and stated, the
/// wish the exchange in force carried, the far party's description in force
/// and the one it answers next, the wish its answer not sent yet carries
/// and whether that answer closes its sending, the calls it took part in,
/// the last its current one unless it ended, and the BYEs seen for a call
/// before it joined it.
#[derive(Debug)]
pub(super) struct State {
    pub(super) saying: Option<ClipName>,
    pub(super) wish: SdpDirection,
    pub(super) own: Option<SdpDirection>,
    pub(super) wish_in_force: Option<SdpDirection>,
    pub(super) offered_with: Option<(SdpDirection, Moment, Mark)>,
    pub(super) stated: SdpDirection,
    pub(super) to_answer: Option<Far>,
    pub(super) answering_with: Option<SdpDirection>,
    pub(super) answering_closed: bool,
    pub(super) far: Option<Far>,
    pub(super) calls: Vec<CallSpan>,
    pub(super) ended: bool,
    pub(super) written: Option<String>,
    pub(super) version: u64,
    pub(super) mark: Mark,
    pub(super) sending: Option<(SocketAddr, ClipName)>,
    pub(super) byes_unjoined: Vec<ByeSeen>,
}

impl State {
    /// A voice that says `clip`, wishes to send and receive, and took part
    /// in no call yet.
    pub(super) fn new(clip: ClipName) -> Self {
        Self {
            saying: Some(clip),
            wish: SdpDirection::SendRecv,
            own: None,
            wish_in_force: None,
            offered_with: None,
            stated: SdpDirection::SendRecv,
            to_answer: None,
            answering_with: None,
            answering_closed: false,
            far: None,
            calls: Vec::new(),
            ended: false,
            written: None,
            version: 0,
            mark: Mark::default(),
            sending: None,
            byes_unjoined: Vec::new(),
        }
    }

    /// The voice takes part in `call_id`'s call, in the dialog `tags` name,
    /// from `at`, a 2xx having `confirmed` it or not: a call other than its
    /// current one begins with nothing in force, what the voice heard from
    /// `from` on its own; the call before ends at `at`; a call whose
    /// dialog's BYE was already seen begins ended at that BYE. A tag the
    /// current call does not know yet it learns. Whether a call began.
    pub(super) fn join(
        &mut self,
        call_id: &str,
        tags: Tags,
        at: Moment,
        from: Mark,
        confirmed: bool,
    ) -> bool {
        let current = self.calls.last_mut().filter(|c| c.call_id == call_id);
        if let Some(call) = current.filter(|_| !self.ended) {
            call.tags.local = call.tags.local.take().or(tags.local);
            call.tags.remote = call.tags.remote.take().or(tags.remote);
            call.confirmed |= confirmed;
            return false;
        }
        if let Some(before) = self.calls.last_mut() {
            before.closed.set(at.ms, None);
            before.holding.set(at.ms, None);
        }
        let bye = self.byes_unjoined.iter().find(|b| b.ends(call_id, &tags));
        let hung_up = bye.map(|b| (b.at, b.heard));
        self.calls.push(CallSpan {
            call_id: call_id.to_string(),
            tags,
            confirmed,
            at,
            from,
            said: Vec::new(),
            far: None,
            closed: Timeline::default(),
            holding: Timeline::default(),
            lets_speak: false,
            unjudged: false,
            hung_up,
        });
        self.ended = hung_up.is_some();
        self.answering_closed = false;
        self.answering_with = None;
        self.own = None;
        self.wish_in_force = None;
        self.far = None;
        true
    }

    /// The voice's current call, which began at its offer of `offered`:
    /// the test holds it from that offer when `offered` does not receive,
    /// the transits before the voice took the answer included.
    pub(super) fn held_from_offer(&mut self, offered: SdpDirection, at: Moment) {
        let call = self.calls.last_mut().filter(|_| !receives(offered));
        if let Some(call) = call {
            call.holding.set(at.ms, Some(()));
        }
    }

    /// The far party's RTP address while the descriptions in force let the
    /// voice send there.
    pub(super) fn sendable(&self) -> Option<SocketAddr> {
        let far = self.far.filter(|_| !self.ended && !self.answering_closed)?;
        let own = self.own?;
        (sends(own) && receives(far.direction)).then_some(far.rtp).flatten()
    }

    /// The current call, unless it ended, notes from `at_ms` what the test
    /// asks of the voice and what the descriptions in force let it do: the
    /// test lets it speak when it says a clip and wishes to send; the
    /// descriptions close it when they let it send nothing though the test
    /// lets it speak and an exchange is in force; the test holds the call
    /// for it when its wish, or the wish the exchange in force carried, does
    /// not receive.
    pub(super) fn track(&mut self, at_ms: u64) {
        let lets_speak = self.saying.is_some() && sends(self.wish);
        let closed = (lets_speak && self.far.is_some() && !self.ended && self.sendable().is_none())
            .then(|| self.closing());
        let holds = !receives(self.wish) || self.wish_in_force.is_some_and(|w| !receives(w));
        let holding = (holds && !self.ended).then_some(());
        let ended = self.ended;
        if let Some(call) = self.calls.last_mut() {
            if !ended {
                call.lets_speak = lets_speak;
            }
            call.closed.set(at_ms, closed);
            call.holding.set(at_ms, holding);
        }
    }

    /// What the far party states that lets the voice send nothing: the
    /// offer it answers next when that answer closes its sending, else the
    /// description in force.
    fn closing(&self) -> FarStated {
        let far = if self.answering_closed { self.to_answer.or(self.far) } else { self.far };
        far.map_or(FarStated::NoAddress, |f| f.stated())
    }

    /// Whether the voice said a clip in its current call.
    pub(super) fn spoke(&self) -> bool {
        self.calls.last().is_some_and(|c| !c.said.is_empty())
    }

    /// The voice says `clip` from `at` in its current call, the span it
    /// said before ended.
    pub(super) fn begin_saying(&mut self, clip: ClipName, at: Moment) {
        self.end_saying(at);
        if let Some(call) = self.calls.last_mut() {
            call.said.push(Said { clip, from: at, until: None });
        }
    }

    /// The span the voice says a clip over ends at `at`.
    pub(super) fn end_saying(&mut self, at: Moment) {
        let open = self.calls.last_mut().and_then(|c| c.said.last_mut());
        if let Some(said) = open.filter(|s| s.until.is_none()) {
            said.until = Some(at);
        }
    }

    /// The far party's description `far` is in force in the current call,
    /// the exchange carrying the voice's wish `wish`.
    pub(super) fn put_in_force(&mut self, far: Far, wish: SdpDirection) {
        self.far = Some(far);
        self.wish_in_force = Some(wish);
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
