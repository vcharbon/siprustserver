//! [`AgentMedia`]: the media verbs of a scripted agent, through
//! [`Agent::media`]. The agent binds its media once, through the run's media
//! view; its descriptions name what it bound; what it says follows the
//! descriptions in force; what it heard is judged against the reference
//! clips by `media-harness`'s classifier.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use media_harness::player::{Heard, Script, ToneEvent, Verb};
use media_harness::{classify, Classification, ClassifyOptions, ClipName};
use sip_message::sdp_doc::SdpDirection;
use sip_message::{SipRequest, SipResponse};

use super::{AgentVoice, RunVoices, Tags, Voice};
use crate::agent::Agent;

/// The media of one agent: its verbs and its expectations. Every verb but
/// [`bind`](Self::bind) panics on an agent whose media is not bound.
///
/// An agent says its own clip, one of the run's distinct clips (alice's,
/// bob's, charlie's): the clip of its name when no other agent of the run
/// says it, else the first no other agent says. It says it from the moment the
/// descriptions in force let it send until its call's BYE. An expectation
/// judges what the agent heard since its last expectation or the last
/// exchange it took part in, whichever is later. A listener declared with
/// [`hears`](Self::hears) is judged at the run's end over the call it was
/// declared in, against the run's
/// [`ListenerQuality`](crate::ListenerQuality).
pub struct AgentMedia {
    agent: String,
    ip: std::net::IpAddr,
    hold: AgentVoice,
}

impl Agent {
    /// The agent's media verbs.
    pub fn media(&self) -> AgentMedia {
        AgentMedia { agent: self.name.clone(), ip: self.addr.ip(), hold: self.voice.clone() }
    }
}

impl AgentMedia {
    /// Bind the agent's media, once: a player on the run's media view at the
    /// next even RTP port of the agent's address, its sends watched by the
    /// run's ledger. Returns the address it receives RTP at. A run binds the
    /// media of three agents at most, one per distinct clip, and only on the
    /// paused clock unless its media goes outside the recording
    /// ([`Harness::media_outside`](crate::Harness::media_outside)): a fourth,
    /// or a bind on a clock that is not paused, is refused with a message
    /// that says so.
    pub async fn bind(&self) -> SocketAddr {
        let voices = self.run().built();
        if let Some(voice) = voices.voice_of(&self.agent) {
            return voice.local;
        }
        voices.bind(&self.agent, self.ip).await.local
    }

    /// The run's voices, built at the first bind.
    #[track_caller]
    fn run(&self) -> &RunVoices {
        let Some(run) = self.hold.run() else {
            panic!("{} is bound on no harness and has no media view", self.agent);
        };
        run
    }

    #[track_caller]
    fn voice(&self) -> Arc<Voice> {
        self.hold.voice(&self.agent).unwrap_or_else(|| panic!("{} has bound no media", self.agent))
    }

    /// The address the agent receives RTP at.
    #[track_caller]
    pub fn addr(&self) -> SocketAddr {
        self.voice().local
    }

    /// The SSRC the agent's stream carries now: what a media waiver names
    /// to cover a shape of that stream alone
    /// ([`WaiverScope::on_stream`](crate::WaiverScope::on_stream)).
    #[track_caller]
    pub fn ssrc(&self) -> u32 {
        self.voice().player.ssrc()
    }

    /// Its descriptions state `stated` from now in place of the address
    /// it receives RTP at: a party behind an address translator states its
    /// private address while its packets leave from and arrive at
    /// [`addr`](Self::addr), the translator's. Refused once the agent wrote
    /// a description: a call states one address from its first offer.
    #[track_caller]
    pub fn state_address(&self, stated: SocketAddr) {
        self.voice().state_at(stated);
    }

    /// The agent's own clip.
    #[track_caller]
    pub fn clip(&self) -> ClipName {
        self.voice().clip
    }

    /// The description the agent offers: its address and the direction it
    /// wishes, send-receive unless it holds the call.
    #[track_caller]
    pub fn offer(&self) -> String {
        self.voice().offer()
    }

    /// The description answering the offer the agent took: its address and
    /// the direction its wish and the offer leave (RFC 3264 §6.1).
    #[track_caller]
    pub fn answer(&self) -> String {
        self.voice().answer()
    }

    /// `request`'s description is an offer the agent answers next.
    #[track_caller]
    pub fn take_offer(&self, request: &SipRequest) {
        let tags = Tags {
            local: request.to().tag().map(str::to_owned),
            remote: request.from().tag().map(str::to_owned),
        };
        self.voice().take_offer(request.body(), request.call_id().as_str(), tags);
    }

    /// The agent sent its answer: the exchange is in force for it, and it
    /// talks when the exchange lets it.
    #[track_caller]
    pub fn answered(&self) {
        self.voice().answered();
    }

    /// `response`'s description answers the agent's offer: the exchange is in
    /// force for it, and it talks when the exchange lets it; a 2xx confirms
    /// the call, so a later re-INVITE's failure ends nothing.
    #[track_caller]
    pub fn take_answer(&self, response: &SipResponse) {
        let tags = Tags {
            local: response.from().tag().map(str::to_owned),
            remote: response.to().tag().map(str::to_owned),
        };
        let confirmed = (200..300).contains(&response.status());
        self.voice().take_answer(response.body(), response.call_id().as_str(), tags, confirmed);
    }

    /// The agent's listener judgement at the run's end, over the current
    /// call of each: what it heard, window by window, is `speaker`'s own
    /// clip over what `speaker` said, said for one clip's length at least;
    /// no audio when the test silenced `speaker` or this agent holds the
    /// call. A `speaker` the test let speak and that sent nothing fails it.
    #[track_caller]
    pub fn hears(&self, speaker: &Agent) {
        self.run().built().hears(self.voice(), speaker.media().voice());
    }

    /// Say the agent's own clip from now on, again and again.
    #[track_caller]
    pub fn say(&self) {
        let voice = self.voice();
        voice.say(Some(voice.clip));
    }

    /// Say `clip` from now on in place of the agent's own: a party that says
    /// what it should not. The run's end still judges its listeners against
    /// its own clip.
    #[track_caller]
    pub fn say_clip(&self, clip: ClipName) {
        self.voice().say(Some(clip));
    }

    /// Stay silent from now on: the agent sends nothing, its stream stays
    /// open. A party silent from before its call never spoke: its listeners
    /// are judged to hear no audio. One silenced in its call is judged over
    /// what it said before.
    #[track_caller]
    pub fn silence(&self) {
        self.voice().say(None);
    }

    /// Send the telephone event `event` lasting `duration` now, then go on
    /// saying what the agent says (RFC 4733); panics when no description in
    /// force lets it send.
    #[track_caller]
    pub fn event(&self, event: u8, duration: Duration) {
        let tone = ToneEvent::new(event, duration, 10)
            .unwrap_or_else(|e| panic!("{}'s event {event}: {e}", self.agent));
        let script = Script::new().then(Verb::Event(tone));
        self.voice().play_then_talk(script, "send an event");
    }

    /// Restart the agent's stream now, a new SSRC, sequence and timestamp
    /// (RFC 3550 §8), then go on saying what it says.
    #[track_caller]
    pub fn restart(&self) {
        let script = Script::new().then(Verb::Restart);
        self.voice().play_then_talk(script, "restart its stream");
    }

    /// Declare that what the agent hears in its current call is not judged
    /// at the run's end: a call whose subject is elsewhere and that may be
    /// too short to judge.
    #[track_caller]
    pub fn expect_no_judgement(&self) {
        self.voice().unjudged();
    }

    /// Hold the call: the agent's next offer states send-only (RFC 3264
    /// §8.4), so the far party stops sending once it answers.
    #[track_caller]
    pub fn hold(&self) {
        self.voice().wish(SdpDirection::SendOnly);
    }

    /// Resume a held call: the agent's next offer states send-receive.
    #[track_caller]
    pub fn resume(&self) {
        self.voice().wish(SdpDirection::SendRecv);
    }

    /// Stop sending for good.
    #[track_caller]
    pub fn stop(&self) {
        self.voice().stop();
    }

    /// Declare that the agent's player refuses `count` sends by the run's end.
    #[track_caller]
    pub fn declare_refused(&self, count: u64) {
        self.run().built().declare_refused(&self.agent, count);
    }

    /// What the agent heard so far.
    #[track_caller]
    pub fn heard(&self) -> Heard {
        self.voice().player.heard()
    }

    /// Assert that what the agent heard since the last mark is `clip`.
    #[track_caller]
    pub fn expect_heard(&self, clip: ClipName) {
        let (heard, since) = self.voice().heard_since_mark();
        let samples = heard.pcm.get(since.samples..).unwrap_or_default();
        let verdict = classify(samples, &ClassifyOptions::default());
        assert_eq!(
            verdict.matched,
            Some(clip),
            "{} heard {:?} ({:?}, {} samples) where {clip}'s clip was expected",
            self.agent,
            verdict.matched,
            verdict.classification,
            samples.len()
        );
    }

    /// Assert that the agent heard no audio since the last mark: no more than
    /// the classifier's shortest sample, or audio under its energy floor.
    #[track_caller]
    pub fn expect_silence(&self) {
        let (heard, since) = self.voice().heard_since_mark();
        let samples = heard.pcm.get(since.samples..).unwrap_or_default();
        let verdict = classify(samples, &ClassifyOptions::default());
        assert!(
            matches!(verdict.classification, Classification::NoAudio | Classification::Silence),
            "{} heard {:?} ({:?}, {} samples) where silence was expected",
            self.agent,
            verdict.matched,
            verdict.classification,
            samples.len()
        );
    }

    /// Assert that the agent heard the telephone event `event` end since the
    /// last mark (RFC 4733 §2.5.1.4).
    #[track_caller]
    pub fn expect_event(&self, event: u8) {
        let (heard, since) = self.voice().heard_since_mark();
        let events = heard.events.get(since.events..).unwrap_or_default();
        assert!(
            events.iter().any(|e| e.event == event && e.ended),
            "{} heard no end of event {event} since its last mark: {events:?}",
            self.agent
        );
    }
}
