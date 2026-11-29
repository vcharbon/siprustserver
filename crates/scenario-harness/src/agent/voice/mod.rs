//! An agent's media: one RTP player bound on the run's media view, the
//! session descriptions the agent states and takes, what it says and what it
//! heard. It sends only while the two descriptions in force let it, its own
//! stating a sending direction and the far party's a receiving one (RFC 3264
//! §6.1): as answerer from its answer's send, as offerer from the answer's
//! receipt (§8.3.2), and never after the BYE of its call (RFC 3261 §15).
//!
//! - `description`: the session description a voice states.
//! - `talk`: the plays that say a clip for as long as the voice talks.
//! - `run`: the run's voices, the ledger of their sends, who hears whom.
//! - `judgement`: the end-of-run judgement of what each listener heard.
//! - `verbs`: [`AgentMedia`], the agent's media verbs a test calls.

mod description;
mod judgement;
mod run;
mod talk;
mod verbs;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use media_harness::player::{Heard, Player, Script, Verb};
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::first_audio_stream;
use tokio::time::Instant;

pub(crate) use run::Voices;
pub use verbs::AgentMedia;

use talk::Talk;

/// The agent's hold on its media: the run's voices it binds through, and its
/// own voice once bound, shared by every clone of the agent.
#[derive(Clone, Default)]
pub(crate) struct AgentVoice {
    run: Option<Arc<Voices>>,
    bound: Arc<Mutex<Option<Arc<Voice>>>>,
}

impl AgentVoice {
    /// The hold of an agent bound on a harness, which binds its media through
    /// `run`.
    pub(crate) fn on(run: Arc<Voices>) -> Self {
        Self { run: Some(run), bound: Arc::default() }
    }

    /// The voice, once bound.
    fn voice(&self) -> Option<Arc<Voice>> {
        self.bound.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The voice stops for good when the BYE of `call_id` is sent or
    /// received, `call_id` being its call's.
    pub(crate) fn hang_up(&self, call_id: &str) {
        if let Some(voice) = self.voice() {
            voice.hang_up(call_id);
        }
    }

    /// Before the BYE of a call between this agent and `far`: let the run's
    /// media calls go on until each listener heard one clip
    /// ([`Voices::let_talk`]), then both fall silent and the fabric delivers
    /// what they sent, so no packet meets an element that released the call.
    /// Nothing when neither bound media.
    pub(crate) async fn wind_down(&self, far: &AgentVoice) {
        let voices: Vec<Arc<Voice>> = [self.voice(), far.voice()].into_iter().flatten().collect();
        let Some(run) = self.run.as_ref().filter(|_| !voices.is_empty()) else { return };
        run.let_talk().await;
        run.fall_silent(&voices).await;
    }
}

/// The far party's description of a stream: where it receives RTP and which
/// way it lets media flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Far {
    rtp: Option<SocketAddr>,
    direction: SdpDirection,
}

impl Far {
    /// The first audio stream `body` describes, `None` when it describes none.
    fn of(body: &[u8]) -> Option<Self> {
        first_audio_stream(body).map(|s| Self { rtp: s.rtp, direction: s.direction })
    }
}

/// What a voice heard up to an instant: the samples, the events and the
/// datagrams, so what came after is judged on its own.
#[derive(Debug, Clone, Copy, Default)]
struct Mark {
    samples: usize,
    events: usize,
    packets: u64,
}

impl Mark {
    fn of(heard: &Heard) -> Self {
        Self { samples: heard.pcm.len(), events: heard.events.len(), packets: heard.packets }
    }
}

/// One span a voice said a clip over: from its start to its end, `None`
/// while it goes on.
#[derive(Debug, Clone, Copy)]
struct Said {
    clip: ClipName,
    from: Instant,
    until: Option<Instant>,
}

impl Said {
    /// How long the span lasted, up to now while it goes on.
    fn length(&self) -> Duration {
        self.until.unwrap_or_else(Instant::now).saturating_duration_since(self.from)
    }
}

/// One call a voice took part in: its Call-ID, what the voice had heard when
/// it began, the spans it said a clip over, the time telephone events took
/// from them, the far party's description last in force, whether the test
/// silenced the voice or held the call at some point of it, and whether the
/// test declared what the voice hears in it unjudged. What it heard in the
/// call runs to the beginning of its next call.
#[derive(Debug)]
struct CallSpan {
    call_id: String,
    from: Mark,
    said: Vec<Said>,
    events: Duration,
    far: Option<Far>,
    silenced: bool,
    held: bool,
    unjudged: bool,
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
struct State {
    saying: Option<ClipName>,
    wish: SdpDirection,
    own: Option<SdpDirection>,
    offered_with: Option<SdpDirection>,
    stated: SdpDirection,
    to_answer: Option<Far>,
    answering_closed: bool,
    far: Option<Far>,
    calls: Vec<CallSpan>,
    ended: bool,
    written: Option<String>,
    version: u64,
    mark: Mark,
    sending: Option<(SocketAddr, ClipName)>,
}

impl State {
    /// The voice takes part in `call_id`'s call from now: a call other than
    /// its current one begins with nothing in force.
    fn join(&mut self, call_id: &str, heard: &Heard) {
        let current = self.calls.last().is_some_and(|c| c.call_id == call_id);
        if current && !self.ended {
            return;
        }
        self.calls.push(CallSpan {
            call_id: call_id.to_string(),
            from: Mark::of(heard),
            said: Vec::new(),
            events: Duration::ZERO,
            far: None,
            silenced: false,
            held: false,
            unjudged: false,
        });
        self.note_intent();
        self.ended = false;
        self.answering_closed = false;
        self.own = None;
        self.far = None;
    }

    /// The current call, unless it ended, notes what the test asks of the
    /// voice now: silent when it says nothing or wishes not to send, holding
    /// when it wishes not to receive.
    fn note_intent(&mut self) {
        let silenced = self.saying.is_none() || !sends(self.wish);
        let held = !receives(self.wish);
        if let Some(call) = self.calls.last_mut().filter(|_| !self.ended) {
            call.silenced |= silenced;
            call.held |= held;
        }
    }

    /// Whether the voice said a clip in its current call.
    fn spoke(&self) -> bool {
        self.calls.last().is_some_and(|c| !c.said.is_empty())
    }

    /// The voice says `clip` from now in its current call, the span it said
    /// before ended.
    fn begin_saying(&mut self, clip: ClipName) {
        self.end_saying();
        if let Some(call) = self.calls.last_mut() {
            call.said.push(Said { clip, from: Instant::now(), until: None });
        }
    }

    /// The span the voice says a clip over ends now.
    fn end_saying(&mut self) {
        let open = self.calls.last_mut().and_then(|c| c.said.last_mut());
        if let Some(said) = open.filter(|s| s.until.is_none()) {
            said.until = Some(Instant::now());
        }
    }

    /// The far party's description `far` is in force in the current call.
    fn put_in_force(&mut self, far: Far) {
        self.far = Some(far);
        if let Some(call) = self.calls.last_mut() {
            call.far = Some(far);
        }
    }
}

/// One agent's media.
pub(crate) struct Voice {
    agent: String,
    clip: ClipName,
    local: SocketAddr,
    player: Arc<Player>,
    talk: Talk,
    state: Mutex<State>,
}

impl Voice {
    /// The voice of `agent`, whose own clip is `clip`, playing through
    /// `player` bound at `local`; it says its own clip once a call lets it.
    fn new(agent: String, clip: ClipName, local: SocketAddr, player: Player) -> Self {
        let player = Arc::new(player);
        let state = State {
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
        };
        Self {
            agent,
            clip,
            local,
            talk: Talk::new(player.clone()),
            player,
            state: Mutex::new(state),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where the voice sends and what it says while the descriptions in force
    /// let it send, `None` otherwise.
    fn target(state: &State) -> Option<(SocketAddr, ClipName)> {
        let to = Self::sendable(state)?;
        state.saying.map(|clip| (to, clip))
    }

    /// The far party's RTP address while the descriptions in force let the
    /// voice send there.
    fn sendable(state: &State) -> Option<SocketAddr> {
        let far = state.far.filter(|_| !state.ended && !state.answering_closed)?;
        let own = state.own?;
        (sends(own) && receives(far.direction)).then_some(far.rtp).flatten()
    }

    /// Bring the player in line with the state: talking to the target, or
    /// quiet when there is none. The first talk of a call after the voice's
    /// first restarts its stream: a new call is a new RTP session (RFC 3550
    /// §8).
    fn apply(&self, state: &mut State) {
        let target = Self::target(state);
        if target == state.sending {
            return;
        }
        match target {
            Some((to, clip)) => {
                let later_call = state.calls.len() > 1;
                let first_talk = !state.spoke();
                state.begin_saying(clip);
                let prefix = if later_call && first_talk {
                    Script::new().then(Verb::Restart)
                } else {
                    Script::new()
                };
                self.talk.say(prefix, to, Some(clip));
            }
            None => {
                state.end_saying();
                if let Some((to, _)) = state.sending {
                    self.talk.quiet(to);
                }
            }
        }
        state.sending = target;
    }

    /// Play `prefix`, which takes `takes` from what the voice says, to the
    /// far party, then go on saying what the voice says; panics when the
    /// descriptions in force let it send nothing.
    #[track_caller]
    fn play_then_talk(&self, prefix: Script, takes: Duration, what: &str) {
        let mut state = self.state();
        let Some(to) = Self::sendable(&state) else {
            panic!("{} cannot {what}: no description in force lets it send", self.agent);
        };
        let clip = state.saying;
        match clip {
            Some(clip) => state.begin_saying(clip),
            None => state.end_saying(),
        }
        if let Some(call) = state.calls.last_mut().filter(|_| clip.is_some()) {
            call.events = call.events.saturating_add(takes);
        }
        state.sending = clip.map(|clip| (to, clip));
        self.talk.say(prefix, to, clip);
    }

    /// The description the voice offers: its address and its wish; what it
    /// sends changes only once the offer is answered.
    fn offer(&self) -> String {
        let mut state = self.state();
        let direction = state.wish;
        state.offered_with = Some(direction);
        self.write(&mut state, direction)
    }

    /// The description answering the offer it took: its address, and the
    /// direction its wish and the offer leave (RFC 3264 §6.1). An answer
    /// that closes the voice's sending silences it now, before the answer
    /// leaves; one that opens it lets it send once the answer is sent
    /// ([`answered`](Self::answered)).
    #[track_caller]
    fn answer(&self) -> String {
        let mut state = self.state();
        let Some(offer) = state.to_answer else {
            panic!("{} answers no offer: take one first", self.agent);
        };
        let direction = sip_message::sdp_answer::answer_direction(state.wish, offer.direction);
        let closes = !sends(direction) || offer.rtp.is_none() || !receives(offer.direction);
        state.answering_closed = closes;
        self.apply(&mut state);
        self.write(&mut state, direction)
    }

    /// `body`, of `call_id`'s call, is an offer the voice answers next; the
    /// voice takes part in that call from now.
    #[track_caller]
    fn take_offer(&self, body: &[u8], call_id: &str) {
        let Some(far) = Far::of(body) else {
            panic!("{} took an offer that describes no audio stream", self.agent);
        };
        let heard = self.player.heard();
        let mut state = self.state();
        state.join(call_id, &heard);
        state.to_answer = Some(far);
        state.answering_closed = false;
        self.apply(&mut state);
    }

    /// The voice sent its answer: the exchange is in force for it.
    #[track_caller]
    fn answered(&self) {
        let heard = self.player.heard();
        let mut state = self.state();
        let Some(far) = state.to_answer.take() else {
            panic!("{} answered no offer", self.agent);
        };
        state.put_in_force(far);
        state.own = Some(state.stated);
        state.answering_closed = false;
        state.mark = Mark::of(&heard);
        self.apply(&mut state);
    }

    /// `body`, of `call_id`'s call, answers the voice's offer: the exchange is
    /// in force for it.
    #[track_caller]
    fn take_answer(&self, body: &[u8], call_id: &str) {
        let Some(far) = Far::of(body) else {
            panic!("{} took an answer that describes no audio stream", self.agent);
        };
        let heard = self.player.heard();
        let mut state = self.state();
        let Some(offered) = state.offered_with.take() else {
            panic!("{} took an answer to no offer", self.agent);
        };
        state.join(call_id, &heard);
        state.own = Some(offered);
        state.put_in_force(far);
        state.mark = Mark::of(&heard);
        self.apply(&mut state);
    }

    /// The BYE of `call_id` was sent or received: the voice stops when it is
    /// its call's.
    fn hang_up(&self, call_id: &str) {
        let mut state = self.state();
        if state.calls.last().is_some_and(|c| c.call_id == call_id) {
            state.ended = true;
            self.apply(&mut state);
        }
    }

    /// The voice says `clip` from now on, or nothing.
    fn say(&self, clip: Option<ClipName>) {
        let mut state = self.state();
        state.saying = clip;
        state.note_intent();
        self.apply(&mut state);
    }

    /// Its wish for the stream's direction: send-only while it holds the call
    /// (RFC 3264 §8.4), in force once an exchange carries it.
    fn wish(&self, direction: SdpDirection) {
        let mut state = self.state();
        state.wish = direction;
        state.note_intent();
    }

    /// Stop sending for good, the call or not.
    fn stop(&self) {
        let mut state = self.state();
        state.ended = true;
        self.apply(&mut state);
    }

    /// The index of the voice's current call among those it took part in,
    /// ended or not; `None` before its first.
    fn current_call(&self) -> Option<usize> {
        self.state().calls.len().checked_sub(1)
    }

    /// What the voice did in its `call`th call.
    fn spoken_in(&self, call: usize) -> Spoken {
        let state = self.state();
        let Some(span) = state.calls.get(call) else { return Spoken::default() };
        let far = span.far.map(|far| match far.rtp {
            Some(_) => FarStated::Direction(far.direction),
            None => FarStated::NoAddress,
        });
        let mut said: Vec<(ClipName, Duration)> = Vec::new();
        for s in &span.said {
            match said.iter_mut().find(|(clip, _)| *clip == s.clip) {
                Some((_, length)) => *length = length.saturating_add(s.length()),
                None => said.push((s.clip, s.length())),
            }
        }
        if let Some((_, own)) = said.iter_mut().find(|(clip, _)| *clip == self.clip) {
            *own = own.saturating_sub(span.events);
        }
        Spoken { said, far, silenced: span.silenced, held: span.held, unjudged: span.unjudged }
    }

    /// What the voice hears in its current call is not judged.
    fn unjudged(&self) {
        if let Some(call) = self.state().calls.last_mut() {
            call.unjudged = true;
        }
    }

    /// How long the voice said a clip in its current call so far.
    fn said_so_far(&self) -> Duration {
        let state = self.state();
        let said = state.calls.last().map(|c| c.said.iter().map(Said::length).sum());
        said.unwrap_or_default()
    }

    /// What the voice had heard when its `call`th call began, and when its
    /// next began, `None` for its last.
    fn span(&self, call: usize) -> (Mark, Option<Mark>) {
        let state = self.state();
        let from = state.calls.get(call).map(|c| c.from).unwrap_or_default();
        (from, state.calls.get(call.saturating_add(1)).map(|c| c.from))
    }

    /// Whether the voice is saying a clip now.
    fn talking(&self) -> bool {
        self.state().sending.is_some()
    }

    /// What it heard since the last mark, the mark moved to now.
    fn heard_since_mark(&self) -> (Heard, Mark) {
        let heard = self.player.heard();
        let mut state = self.state();
        let since = state.mark;
        state.mark = Mark::of(&heard);
        (heard, since)
    }

    /// The description stating `direction`, its version moved on whenever
    /// what it states changes (RFC 3264 §8).
    fn write(&self, state: &mut State, direction: SdpDirection) -> String {
        let unversioned = description::write(&self.agent, self.local, 0, direction);
        if state.written.as_ref() != Some(&unversioned) {
            state.version = state.version.saturating_add(1);
            state.written = Some(unversioned);
        }
        state.stated = direction;
        description::write(&self.agent, self.local, state.version, direction)
    }
}

/// Whether `direction` lets its author send.
fn sends(direction: SdpDirection) -> bool {
    matches!(direction, SdpDirection::SendRecv | SdpDirection::SendOnly)
}

/// Whether `direction` lets its author receive.
fn receives(direction: SdpDirection) -> bool {
    matches!(direction, SdpDirection::SendRecv | SdpDirection::RecvOnly)
}
