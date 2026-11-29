//! An agent's media: one RTP player bound on the run's media view, the
//! session descriptions the agent states and takes, what it says and what it
//! heard. It sends only while the two descriptions in force let it, its own
//! stating a sending direction and the far party's a receiving one (RFC 3264
//! §6.1): as answerer from its answer's send, as offerer from the answer's
//! receipt (§8.3.2), and never after the BYE of its call (RFC 3261 §15).
//!
//! - `description`: the session description a voice states.
//! - `state`: what a voice states, says and took part in.
//! - `talk`: the plays that say a clip for as long as the voice talks.
//! - `run`: the run's voices, the ledger of their sends, who hears whom.
//! - `shared`: the run's voices as a harness and its agents share them,
//!   and the listener judgement's findings, waivers applied.
//! - `judgement`: the end-of-run judgement of what each listener heard.
//! - `latency`: the media path's latency from a speaker to its listener.
//! - `verbs`: [`AgentMedia`], the agent's media verbs a test calls.

mod description;
mod judgement;
mod latency;
mod run;
mod shared;
mod state;
mod talk;
mod verbs;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use media_harness::player::{Heard, Player, Script, Verb};
use media_harness::ClipName;
use sip_message::sdp_doc::SdpDirection;

pub use judgement::ListenerQuality;
use run::Voices;
pub use shared::collected_finding_gates;
pub(crate) use shared::RunVoices;
pub use verbs::AgentMedia;

use state::{receives, sends, Far, FarStated, Mark, Said, Spoken, State};
use talk::Talk;

/// The agent's hold on its media: the run's voices when a harness binds the
/// agent, none for an agent of a load binder. Its voice, once bound, is the
/// run's voice of its name, so every clone of the agent shares it; an agent
/// that binds no media holds this pointer and nothing else.
#[derive(Clone, Default)]
pub(crate) struct AgentVoice(Option<Arc<RunVoices>>);

impl AgentVoice {
    /// The hold of an agent no harness binds: no media, nothing allocated.
    pub(crate) const NONE: AgentVoice = AgentVoice(None);

    /// The hold of an agent bound on a harness, which binds its media through
    /// `run`.
    pub(crate) fn on(run: Arc<RunVoices>) -> Self {
        Self(Some(run))
    }

    /// The run's voices, once a bind built them.
    fn voices(&self) -> Option<&Voices> {
        self.0.as_ref()?.get()
    }

    /// The voice of `agent`, once bound.
    fn voice(&self, agent: &str) -> Option<Arc<Voice>> {
        self.voices()?.voice_of(agent)
    }

    /// Whether `agent` bound its media.
    pub(crate) fn bound(&self, agent: &str) -> bool {
        self.voice(agent).is_some()
    }

    /// The voice of `agent` stops for good when the BYE of `call_id` is sent
    /// or received, `call_id` being its call's.
    pub(crate) fn hang_up(&self, agent: &str, call_id: &str) {
        if let Some(voice) = self.voice(agent) {
            voice.hang_up(call_id);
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
    player: Arc<Player>,
    talk: Talk,
    state: Mutex<State>,
}

impl Voice {
    /// The voice of `agent`, whose own clip is `clip`, playing through
    /// `player` bound at `local`; it says its own clip once a call lets it.
    fn new(agent: String, clip: ClipName, local: SocketAddr, player: Player) -> Self {
        let player = Arc::new(player);
        let state = State::new(clip);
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
        let heard = Mark::of(&self.player.heard());
        let mut state = self.state();
        let direction = state.wish;
        state.offered_with = Some((direction, heard));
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
        state.join(call_id, Mark::of(&heard));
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
        let Some((offered, offered_from)) = state.offered_with.take() else {
            panic!("{} took an answer to no offer", self.agent);
        };
        state.join(call_id, offered_from);
        state.own = Some(offered);
        state.put_in_force(far);
        state.mark = Mark::of(&heard);
        self.apply(&mut state);
    }

    /// The BYE of `call_id` was sent or received: the voice stops when it is
    /// its call's.
    fn hang_up(&self, call_id: &str) {
        let heard = Mark::of(&self.player.heard());
        let mut state = self.state();
        if let Some(call) = state.calls.last_mut().filter(|c| c.call_id == call_id) {
            call.hung_up.get_or_insert((tokio::time::Instant::now(), heard));
            state.ended = true;
            self.apply(&mut state);
        }
    }

    /// When the voice hung its `call`th call up and what it had heard by
    /// then, `None` while the call goes on.
    fn hung_up(&self, call: usize) -> Option<(tokio::time::Instant, Mark)> {
        self.state().calls.get(call).and_then(|c| c.hung_up)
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

    /// What the voice did in its `call`th call, what it said counted up to
    /// `cut` when there is one.
    fn spoken_in(&self, call: usize, cut: Option<tokio::time::Instant>) -> Spoken {
        let state = self.state();
        let Some(span) = state.calls.get(call) else { return Spoken::default() };
        let far = span.far.map(|far| match far.rtp {
            Some(_) => FarStated::Direction(far.direction),
            None => FarStated::NoAddress,
        });
        let mut said: Vec<(ClipName, Duration)> = Vec::new();
        for s in &span.said {
            let length = s.length_until(cut);
            match said.iter_mut().find(|(clip, _)| *clip == s.clip) {
                Some((_, total)) => *total = total.saturating_add(length),
                None => said.push((s.clip, length)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_that_binds_no_media_holds_one_null_pointer_built_as_a_constant() {
        const HELD: AgentVoice = AgentVoice::NONE;
        assert!(HELD.0.is_none());
        assert_eq!(std::mem::size_of::<AgentVoice>(), std::mem::size_of::<usize>());
    }
}
