//! An agent's media: one RTP player bound on the run's media view, the
//! session descriptions the agent states and takes, what it says and what it
//! heard. It sends only while the two descriptions in force let it, its own
//! stating a sending direction and the far party's a receiving one (RFC 3264
//! §6.1): as answerer from its answer's send, as offerer from the answer's
//! receipt (§8.3.2), and never after the BYE of its call (RFC 3261 §15).
//!
//! - `description`: the session description a voice states.
//! - `talk`: the plays that say a clip for as long as the voice talks.
//! - `run`: the run's voices, the ledger of their sends and the end-of-run
//!   judgement of what each heard.
//! - `verbs`: [`AgentMedia`], the agent's media verbs a test calls.

mod description;
mod run;
mod talk;
mod verbs;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use media_harness::player::{Heard, Player, Script, Verb};
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::first_audio_stream;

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

/// One call a voice took part in: its Call-ID, what the voice had heard when
/// it began, and whether the voice sent audio in it. What it heard in the call
/// runs to the beginning of its next call.
#[derive(Debug)]
struct CallSpan {
    call_id: String,
    from: Mark,
    spoke: bool,
}

/// A voice's state: what it says, the directions in force and stated, the
/// far party's description in force and the one it answers next, and the
/// calls it took part in, the last its current one unless it ended.
#[derive(Debug)]
struct State {
    saying: Option<ClipName>,
    wish: SdpDirection,
    own: Option<SdpDirection>,
    offered_with: Option<SdpDirection>,
    stated: SdpDirection,
    to_answer: Option<Far>,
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
            spoke: false,
        });
        self.ended = false;
        self.own = None;
        self.far = None;
    }

    /// The voice sent audio in its current call.
    fn spoke(&mut self) {
        if let Some(call) = self.calls.last_mut() {
            call.spoke = true;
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
        let far = state.far.filter(|_| !state.ended)?;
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
                let first_talk = !state.calls.last().is_some_and(|c| c.spoke);
                state.spoke();
                let prefix = if later_call && first_talk {
                    Script::new().then(Verb::Restart)
                } else {
                    Script::new()
                };
                self.talk.say(prefix, to, Some(clip));
            }
            None => {
                if let Some((to, _)) = state.sending {
                    self.talk.quiet(to);
                }
            }
        }
        state.sending = target;
    }

    /// Play `prefix` to the far party, then go on saying what the voice says;
    /// panics when the descriptions in force let it send nothing.
    #[track_caller]
    fn play_then_talk(&self, prefix: Script, what: &str) {
        let mut state = self.state();
        let Some(to) = Self::sendable(&state) else {
            panic!("{} cannot {what}: no description in force lets it send", self.agent);
        };
        let clip = state.saying;
        if clip.is_some() {
            state.spoke();
        }
        state.sending = clip.map(|clip| (to, clip));
        self.talk.say(prefix, to, clip);
    }

    /// The description the voice offers: its address and its wish. An offer
    /// that does not let it send silences it at once, before it is sent.
    fn offer(&self) -> String {
        let mut state = self.state();
        let direction = state.wish;
        state.offered_with = Some(direction);
        let body = self.write(&mut state, direction);
        if !sends(direction) {
            state.own = Some(direction);
            self.apply(&mut state);
        }
        body
    }

    /// The description answering the offer it took: its address, and the
    /// direction its wish and the offer leave (RFC 3264 §6.1). An answer
    /// that does not let it send silences it at once, before it is sent:
    /// the exchange is in force for the answerer from its send.
    #[track_caller]
    fn answer(&self) -> String {
        let mut state = self.state();
        let Some(offer) = state.to_answer else {
            panic!("{} answers no offer: take one first", self.agent);
        };
        let direction = sip_message::sdp_answer::answer_direction(state.wish, offer.direction);
        let body = self.write(&mut state, direction);
        if !(sends(direction) && receives(offer.direction)) {
            state.own = Some(direction);
            state.far = Some(offer);
            self.apply(&mut state);
        }
        body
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
    }

    /// The voice sent its answer: the exchange is in force for it.
    #[track_caller]
    fn answered(&self) {
        let heard = self.player.heard();
        let mut state = self.state();
        let Some(far) = state.to_answer.take() else {
            panic!("{} answered no offer", self.agent);
        };
        state.far = Some(far);
        state.own = Some(state.stated);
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
        state.far = Some(far);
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
        self.apply(&mut state);
    }

    /// Its wish for the stream's direction: send-only while it holds the call
    /// (RFC 3264 §8.4), in force once an exchange carries it.
    fn wish(&self, direction: SdpDirection) {
        self.state().wish = direction;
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

    /// Whether the voice sent audio in its `call`th call.
    fn spoke_in(&self, call: usize) -> bool {
        self.state().calls.get(call).is_some_and(|c| c.spoke)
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
