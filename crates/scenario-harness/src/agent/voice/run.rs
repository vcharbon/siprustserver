//! The run's voices: where each binds (an RTP port of its agent's address,
//! even, from [`FIRST_PORT`] up, RFC 3550 §11), the ledger every player is
//! watched by, who hears whom, and what the run's end asserts of it. A run
//! binds nothing here until an agent asks: a run without media opens no
//! media bind, no lane and no player.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use layer_harness::{NetworkTag, Recorder};
use media_harness::player::{Player, PlayerConfig, FRAME_SAMPLES, PTIME};
use media_harness::{
    classify, reference_clip, Classification, ClassifyOptions, ClipName, SendLedger,
};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{ParanoidSignalingNetwork, RecordingSignalingNetwork, RfcFinding};

use super::Voice;

/// The first RTP port a voice binds: the start of the dynamic range RTP
/// is customarily given, far from the ports the canonical descriptions state.
const FIRST_PORT: u16 = 16384;

/// The clips the run's voices say, one each.
const CLIPS: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

/// The rule a listener that heard other than the run expects is reported
/// under where the run's end collects its findings.
const LISTENER_RULE: &str = "listener-heard";

/// The inbound queue bound of a voice's bind.
const QUEUE_MAX: usize = 1024;

/// How long [`Voices::let_talk`] lets a call run at most: three clips.
const TALK_STEPS: usize = 300;

/// How long [`Voices::fall_silent`] waits at most for the fabric to deliver
/// what is in flight.
const DRAIN: Duration = Duration::from_secs(1);

/// The run's voices.
pub(crate) struct Voices {
    recording: RecordingSignalingNetwork,
    recorder: Recorder,
    next_port: Mutex<u16>,
    bound: Mutex<Vec<Arc<Voice>>>,
    hears: Mutex<Vec<Hearing>>,
    sends: SendLedger,
}

impl Voices {
    /// The voices of the run `recording` records on `recorder`.
    pub(crate) fn new(recording: RecordingSignalingNetwork, recorder: Recorder) -> Self {
        Self {
            recording,
            recorder,
            next_port: Mutex::new(FIRST_PORT),
            bound: Mutex::default(),
            hears: Mutex::default(),
            sends: SendLedger::default(),
        }
    }

    /// Bind the voice of `agent` on `ip`: a player at the next RTP port, on a
    /// media bind of the recording laned `<agent>-media`, watched by the
    /// run's ledger, saying the clip of its name when no voice says it yet,
    /// else the first clip no voice of the run says.
    pub(super) async fn bind(&self, agent: &str, ip: std::net::IpAddr) -> Arc<Voice> {
        let clip = {
            let bound = lock(&self.bound);
            let free = |clip: &&ClipName| bound.iter().all(|v| v.clip != **clip);
            let named = CLIPS.iter().filter(free).find(|clip| clip.as_str() == agent);
            *named.or_else(|| CLIPS.iter().find(free)).unwrap_or_else(|| {
                panic!("{agent} binds media past the run's {} distinct clips", CLIPS.len())
            })
        };
        let at = SocketAddr::new(ip, self.take_port());
        let lane = media_lane(agent);
        self.recorder.register_lane(at, lane.clone(), NetworkTag::Ext);
        let roles = HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let opts = BindUdpOpts::new(at, QUEUE_MAX).with_roles(roles);
        let network = ParanoidSignalingNetwork::new(Arc::new(self.recording.media_view()));
        let endpoint = network
            .bind_udp(opts)
            .await
            .unwrap_or_else(|e| panic!("{agent}'s media bind at {at} failed: {e}"));
        let player = Player::new(endpoint, PlayerConfig::for_address(at))
            .unwrap_or_else(|e| panic!("{agent}'s player: {e}"));
        self.sends.watch(&lane, &player);
        let voice = Arc::new(Voice::new(agent.to_string(), clip, at, player));
        lock(&self.bound).push(voice.clone());
        voice
    }

    fn take_port(&self) -> u16 {
        let mut next = lock(&self.next_port);
        let port = *next;
        *next = port.checked_add(2).expect("the run ran out of RTP ports");
        port
    }

    /// `listener` hears `speaker` in the current call of each: at the run's
    /// end, what it heard in that call is `speaker`'s own clip, or no audio
    /// when `speaker` never spoke in its own.
    #[track_caller]
    pub(super) fn hears(&self, listener: Arc<Voice>, speaker: Arc<Voice>) {
        let (Some(listener_call), Some(speaker_call)) =
            (listener.current_call(), speaker.current_call())
        else {
            panic!("{} hears {} in no call of theirs", listener.agent, speaker.agent);
        };
        lock(&self.hears).push(Hearing { listener, listener_call, speaker, speaker_call });
    }

    /// Let the run's calls go on, a packet time at a time, until each
    /// listener whose speaker talks now has heard one clip's packets in its
    /// current call, three clips at most: a call hung up sooner is too short
    /// to judge.
    pub(crate) async fn let_talk(&self) {
        let owing: Vec<(Arc<Voice>, Arc<Voice>, u64)> = lock(&self.hears)
            .iter()
            .filter(|h| h.listener.current_call() == Some(h.listener_call))
            .map(|h| {
                let from = h.listener.span(h.listener_call).0.packets;
                let due = from.saturating_add(packets_of(h.speaker.clip));
                (h.listener.clone(), h.speaker.clone(), due)
            })
            .collect();
        for _ in 0..TALK_STEPS {
            let owed = owing.iter().any(|(listener, speaker, due)| {
                speaker.talking() && listener.player.packets_heard() < *due
            });
            if !owed {
                return;
            }
            sip_clock::testkit::advance_settled(PTIME).await;
        }
    }

    /// `voices` stop sending, then the fabric delivers what is in flight,
    /// [`DRAIN`] at most.
    pub(super) async fn fall_silent(&self, voices: &[Arc<Voice>]) {
        for voice in voices {
            voice.stop();
        }
        self.recording.await_in_flight(DRAIN).await;
    }

    /// Every voice stops sending.
    pub(crate) fn quiet(&self) {
        for voice in lock(&self.bound).iter() {
            voice.stop();
        }
    }

    /// Watch the refused sends of `player`, a simulated party's named
    /// `name`, on the run's ledger.
    pub(crate) fn watch(&self, name: &str, player: &Player) {
        self.sends.watch(name, player);
    }

    /// Assert that no player met a refused send but those declared.
    pub(crate) fn check_sends(&self) {
        self.sends.check();
    }

    /// The listener judgement: each listener heard, in its call, its
    /// speaker's own clip, or no audio from a speaker that never spoke in
    /// its own. A gating finding of rule [`LISTENER_RULE`] per listener
    /// judged wrong, on the listener's media lane, its speaker's the
    /// counterpart; none when every listener heard right.
    pub(crate) fn misheard_findings(&self) -> Vec<RfcFinding> {
        lock(&self.hears)
            .iter()
            .filter_map(|h| {
                Some(RfcFinding {
                    rule: LISTENER_RULE.to_string(),
                    lane: media_lane(&h.listener.agent),
                    detail: h.misheard()?,
                    advisory: false,
                    offending: None,
                    charged: None,
                    counterpart: Some(media_lane(&h.speaker.agent)),
                })
            })
            .collect()
    }

    /// The listener judgement's failure of the run named `run`: `None` when
    /// every listener heard right, else a line per listener judged wrong.
    pub(crate) fn misheard_failure(&self, run: &str) -> Option<String> {
        let wrong: Vec<String> = self.misheard_findings().into_iter().map(|f| f.detail).collect();
        (!wrong.is_empty()).then(|| {
            format!("[{run}] red because a listener heard the wrong audio:\n{}", wrong.join("\n"))
        })
    }

    /// Declare that the player of `agent` refuses `count` sends by the run's
    /// end.
    pub(super) fn declare_refused(&self, agent: &str, count: u64) {
        self.sends.declare_refused(&media_lane(agent), count);
    }
}

/// The lane of `agent`'s media bind.
fn media_lane(agent: &str) -> String {
    format!("{agent}-media")
}

/// A listener hearing a speaker, each in one call of its own, by the index of
/// that call among those it took part in.
struct Hearing {
    listener: Arc<Voice>,
    listener_call: usize,
    speaker: Arc<Voice>,
    speaker_call: usize,
}

impl Hearing {
    /// What the listener heard of the speaker in its call, when it is not
    /// what the run expects.
    fn misheard(&self) -> Option<String> {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let heard = listener.player.heard().pcm;
        let (from, until) = listener.span(self.listener_call);
        let until = until.map_or(heard.len(), |m| m.samples);
        let samples = heard.get(from.samples..until).unwrap_or_default();
        let verdict = classify(samples, &ClassifyOptions::default());
        let seconds = samples.len() as f64 / f64::from(media_harness::CLIP_SAMPLE_RATE);
        let what = match verdict.matched {
            Some(clip) => format!("{clip}'s clip"),
            None => format!("{:?}", verdict.classification),
        };
        let call = self.listener_call.saturating_add(1);
        if speaker.spoke_in(self.speaker_call) {
            (verdict.matched != Some(speaker.clip)).then(|| {
                format!(
                    "{} heard {what} over {seconds:.2} s in its call {call}, not {}'s own clip ({})",
                    listener.agent, speaker.agent, speaker.clip
                )
            })
        } else {
            let audible = matches!(
                verdict.classification,
                Classification::Matched | Classification::Ambiguous
            );
            audible.then(|| {
                format!(
                    "{} heard {what} in its call {call} where {} said nothing",
                    listener.agent, speaker.agent
                )
            })
        }
    }
}

/// The packets `clip` is said in, one frame each.
fn packets_of(clip: ClipName) -> u64 {
    let packets = reference_clip(clip).len().div_ceil(FRAME_SAMPLES);
    u64::try_from(packets).unwrap_or(u64::MAX)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
