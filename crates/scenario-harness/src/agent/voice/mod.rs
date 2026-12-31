//! An agent's media: one RTP player bound on the run's media view, the
//! session descriptions the agent states and takes, what it says and what it
//! heard. It sends only while the two descriptions in force let it, its own
//! stating a sending direction and the far party's a receiving one (RFC 3264
//! §6.1): as answerer from its answer's send, as offerer from the answer's
//! receipt (§8.3.2), and never after the BYE of its call (RFC 3261 §15).
//!
//! - `description`: the session description a voice states.
//! - `state`: what a voice states, says and took part in.
//! - `ending`: where a voice's call ends.
//! - `timeline`: the spans of a call's time a voice notes.
//! - `talk`: the plays that say a clip for as long as the voice talks.
//! - `run`: the run's voices, the ledger of their sends, who hears whom.
//! - `shared`: the run's voices as a harness and its agents share them,
//!   and the listener judgement's findings, waivers applied.
//! - `judgement`: the end-of-run judgement of what each listener heard.
//! - `quality`: what the media measure accepts, and a measure's level.
//! - `frames`: what a voice said and heard, read off the media trace.
//! - `latency`: the media path's latency from a speaker to its listener.
//! - `verbs`: [`AgentMedia`], the agent's media verbs a test calls.

mod description;
mod ending;
mod frames;
mod judgement;
mod latency;
mod quality;
mod run;
mod secured;
mod shared;
mod state;
mod talk;
mod timeline;
mod verbs;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use layer_harness::Recorder;
use media_harness::player::{Heard, Player, Script, Verb};
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;
use sip_message::SipMessage;

pub use quality::ListenerQuality;
pub(crate) use quality::{Level, Measured, Verdict};
use run::Voices;
pub use shared::collected_finding_gates;
pub(crate) use shared::RunVoices;
pub use verbs::AgentMedia;

use super::run_shared::RunShared;

use state::{receives, sends, CallSpan, Far, FarStated, Mark, Moment, State, Tags};
use talk::Talk;

/// The agent's hold on its media: what its harness shares with it, none for
/// an agent of a load binder. Its voice, once bound, is the run's voice of
/// its name, so every clone of the agent shares it; an agent that binds no
/// media holds this pointer and nothing else.
#[derive(Clone, Default)]
pub(crate) struct AgentVoice(Option<Arc<RunShared>>);

impl AgentVoice {
    /// The hold of an agent no harness binds: no media, nothing allocated.
    pub(crate) const NONE: AgentVoice = AgentVoice(None);

    /// The hold of an agent bound on a harness, which binds its media through
    /// what the harness shares, `run`.
    pub(crate) fn on(run: Arc<RunShared>) -> Self {
        Self(Some(run))
    }

    /// The run's media, `None` for an agent no harness binds.
    fn run(&self) -> Option<&RunVoices> {
        Some(self.0.as_ref()?.voices())
    }

    /// The run's voices, once a bind built them.
    fn voices(&self) -> Option<&Voices> {
        self.run()?.get()
    }

    /// The voice of `agent`, once bound.
    fn voice(&self, agent: &str) -> Option<Arc<Voice>> {
        self.voices()?.voice_of(agent)
    }

    /// Whether `agent` bound its media.
    pub(crate) fn bound(&self, agent: &str) -> bool {
        self.voice(agent).is_some()
    }

    /// `msg`, which `agent` sent (`sent`) or took, meets its voice: one that
    /// ends its call stops it for good ([`Voice::at_message`]).
    pub(crate) fn at_message(&self, agent: &str, msg: &SipMessage, sent: bool) {
        if let Some(voice) = self.voice(agent) {
            voice.at_message(msg, sent);
        }
    }

    /// Before the BYE of a call between `agent` and `far`: let the run's
    /// media calls go on until each listener heard enough to be judged
    /// ([`Voices::let_talk`]). Nothing when neither bound media.
    pub(crate) async fn talk_enough(&self, agent: &str, far: &str) {
        let Some(voices) = self.voices() else { return };
        if voices.voice_of(agent).is_some() || voices.voice_of(far).is_some() {
            voices.let_talk().await;
        }
    }
}

/// One agent's media.
pub(crate) struct Voice {
    agent: String,
    clip: ClipName,
    local: SocketAddr,
    /// The address its descriptions state: `local` unless an address
    /// translator stands before it ([`AgentMedia::state_address`]).
    stated_at: Mutex<SocketAddr>,
    player: Arc<Player>,
    talk: Talk,
    recorder: Recorder,
    state: Mutex<State>,
}

impl Voice {
    /// The voice of `agent`, whose own clip is `clip`, playing through
    /// `player` bound at `local`, its instants read on the run's `recorder`;
    /// it says its own clip once a call lets it.
    fn new(
        agent: String,
        clip: ClipName,
        local: SocketAddr,
        player: Player,
        recorder: Recorder,
    ) -> Self {
        let player = Arc::new(player);
        let state = State::new(clip);
        Self {
            agent,
            clip,
            local,
            stated_at: Mutex::new(local),
            talk: Talk::new(player.clone()),
            player,
            recorder,
            state: Mutex::new(state),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Now, on the run's recording.
    fn now(&self) -> Moment {
        let ms = u64::try_from(self.recorder.clock().now_ms()).unwrap_or(0);
        Moment { ms, stamp: self.recorder.sequencer().issued() }
    }

    /// Where the voice sends and what it says while the descriptions in force
    /// let it send, `None` otherwise.
    fn target(state: &State) -> Option<(SocketAddr, ClipName)> {
        let to = state.sendable()?;
        state.saying.map(|clip| (to, clip))
    }

    /// Bring the player in line with the state, then note what the call's
    /// time is now ([`State::track`]): talking to the target, or quiet when
    /// there is none. The first talk of a call after the voice's first
    /// restarts its stream: a new call is a new RTP session (RFC 3550 §8).
    fn apply(&self, state: &mut State) {
        let now = self.now();
        let target = Self::target(state);
        if target != state.sending {
            match target {
                Some((to, clip)) => {
                    let later_call = state.calls.len() > 1;
                    let first_talk = !state.spoke();
                    state.begin_saying(clip, now);
                    let prefix = if later_call && first_talk {
                        Script::new().then(Verb::Restart)
                    } else {
                        Script::new()
                    };
                    self.talk.say(prefix, to, Some(clip));
                }
                None => {
                    state.end_saying(now);
                    if let Some((to, _)) = state.sending {
                        self.talk.quiet(to);
                    }
                }
            }
            state.sending = target;
        }
        state.track(now.ms);
    }

    /// Play `prefix` to the far party, then go on saying what the voice
    /// says; panics when the descriptions in force let it send nothing.
    #[track_caller]
    fn play_then_talk(&self, prefix: Script, what: &str) {
        let now = self.now();
        let mut state = self.state();
        let Some(to) = state.sendable() else {
            panic!("{} cannot {what}: no description in force lets it send", self.agent);
        };
        let clip = state.saying;
        match clip {
            Some(clip) => state.begin_saying(clip, now),
            None => state.end_saying(now),
        }
        state.sending = clip.map(|clip| (to, clip));
        state.track(now.ms);
        self.talk.say(prefix, to, clip);
    }

    /// The description the voice offers: its address and its wish; what it
    /// sends changes only once the offer is answered.
    fn offer(&self) -> String {
        let heard = Mark::of(&self.player.heard());
        let now = self.now();
        let mut state = self.state();
        let direction = state.wish;
        state.offered_with = Some((direction, now, heard));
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
        state.answering_with = Some(state.wish);
        self.apply(&mut state);
        self.write(&mut state, direction)
    }

    /// `body`, of `call_id`'s call in the dialog `tags` name, is an offer
    /// the voice answers next; the voice takes part in that call from now.
    #[track_caller]
    fn take_offer(&self, body: &[u8], call_id: &str, tags: Tags) {
        let Some(far) = Far::of(body) else {
            panic!("{} took an offer that describes no audio stream", self.agent);
        };
        let heard = self.player.heard();
        let now = self.now();
        let mut state = self.state();
        state.join(call_id, tags, now, Mark::of(&heard), false);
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
        let wish = state.answering_with.take().unwrap_or(state.wish);
        state.put_in_force(far, wish);
        state.own = Some(state.stated);
        state.answering_closed = false;
        state.mark = Mark::of(&heard);
        self.apply(&mut state);
    }

    /// `body`, of `call_id`'s call in the dialog `tags` name, answers the
    /// voice's offer: the exchange is in force for it, and a 2xx carrying it
    /// (`confirmed`) confirms the call (RFC 3261 §13.2.2.4). A call it
    /// begins is held from the offer when the offer held it.
    #[track_caller]
    fn take_answer(&self, body: &[u8], call_id: &str, tags: Tags, confirmed: bool) {
        let Some(far) = Far::of(body) else {
            panic!("{} took an answer that describes no audio stream", self.agent);
        };
        let heard = self.player.heard();
        let mut state = self.state();
        let Some((offered, offered_at, offered_from)) = state.offered_with.take() else {
            panic!("{} took an answer to no offer", self.agent);
        };
        if state.join(call_id, tags, offered_at, offered_from, confirmed) {
            state.held_from_offer(offered, offered_at);
        }
        state.own = Some(offered);
        state.put_in_force(far, offered);
        state.mark = Mark::of(&heard);
        self.apply(&mut state);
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
        let mut state = self.state();
        state.wish = direction;
        self.apply(&mut state);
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

    /// What the voice did in its `call`th call, and when its next began and
    /// what it had heard by then, `None` for its last.
    fn call(&self, call: usize) -> Option<(CallSpan, Option<(Moment, Mark)>)> {
        let state = self.state();
        let next = state.calls.get(call.saturating_add(1)).map(|c| (c.at, c.from));
        state.calls.get(call).cloned().map(|span| (span, next))
    }

    /// What the voice hears in its current call is not judged.
    fn unjudged(&self) {
        if let Some(call) = self.state().calls.last_mut() {
            call.unjudged = true;
        }
    }

    /// How long the voice said a clip in its current call so far.
    fn said_so_far(&self) -> std::time::Duration {
        let now = self.now().ms;
        let state = self.state();
        let said = state.calls.last().map(|c| c.said.iter().map(|s| s.length(now)).sum());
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
        let at = *self.stated_at.lock().unwrap_or_else(PoisonError::into_inner);
        let unversioned = description::write(&self.agent, at, 0, direction);
        if state.written.as_ref() != Some(&unversioned) {
            state.version = state.version.saturating_add(1);
            state.written = Some(unversioned);
        }
        state.stated = direction;
        description::write(&self.agent, at, state.version, direction)
    }

    /// Its descriptions state `stated` from now: refused once it wrote a
    /// description, which stated its bind.
    #[track_caller]
    fn state_at(&self, stated: SocketAddr) {
        assert!(
            self.state().written.is_none(),
            "{} states an address only before its first description",
            self.agent
        );
        *self.stated_at.lock().unwrap_or_else(PoisonError::into_inner) = stated;
    }
}
