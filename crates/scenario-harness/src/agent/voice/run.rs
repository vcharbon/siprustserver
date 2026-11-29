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
use sip_net_testkit::{ParanoidSignalingNetwork, RecordingSignalingNetwork};

use super::Voice;

/// The first RTP port a voice binds: the start of the dynamic range RTP
/// is customarily given, far from the ports the canonical descriptions state.
const FIRST_PORT: u16 = 16384;

/// The clips the run's voices say, one each.
const CLIPS: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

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
    hears: Mutex<Vec<(Arc<Voice>, Arc<Voice>)>>,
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
        let lane = format!("{agent}-media");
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

    /// `listener` hears `speaker`: at the run's end, what it heard is
    /// `speaker`'s own clip, or no audio when `speaker` never spoke.
    pub(super) fn hears(&self, listener: Arc<Voice>, speaker: Arc<Voice>) {
        lock(&self.hears).push((listener, speaker));
    }

    /// Let the run's calls go on, a packet time at a time, until each
    /// listener whose speaker talks now has heard one clip of audio, three
    /// clips at most: a call hung up sooner is too short to judge.
    pub(crate) async fn let_talk(&self) {
        let pairs: Vec<(Arc<Voice>, Arc<Voice>, u64)> = lock(&self.hears)
            .iter()
            .map(|(listener, speaker)| {
                (listener.clone(), speaker.clone(), packets_of(speaker.clip))
            })
            .collect();
        for _ in 0..TALK_STEPS {
            let owed = pairs.iter().any(|(listener, speaker, clip)| {
                speaker.talking() && listener.player.packets_heard() < *clip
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

    /// What the run's end asserts of its voices: no player met a refused send
    /// but those declared, and each listener heard its speaker's own clip, or
    /// no audio from a speaker that never spoke. The failure names each
    /// listener judged wrong.
    pub(crate) fn judge(&self) -> Result<(), String> {
        self.sends.check();
        let wrong: Vec<String> = lock(&self.hears)
            .iter()
            .filter_map(|(listener, speaker)| misheard(listener, speaker))
            .collect();
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong.join("\n"))
        }
    }

    /// Declare that the player of `agent` refuses `count` sends by the run's
    /// end.
    pub(super) fn declare_refused(&self, agent: &str, count: u64) {
        self.sends.declare_refused(&format!("{agent}-media"), count);
    }
}

/// What `listener` heard of `speaker`, when it is not what the run expects.
fn misheard(listener: &Voice, speaker: &Voice) -> Option<String> {
    let heard = listener.player.heard();
    let verdict = classify(&heard.pcm, &ClassifyOptions::default());
    let seconds = heard.pcm.len() as f64 / f64::from(media_harness::CLIP_SAMPLE_RATE);
    let what = match verdict.matched {
        Some(clip) => format!("{clip}'s clip"),
        None => format!("{:?}", verdict.classification),
    };
    if speaker.spoke() {
        (verdict.matched != Some(speaker.clip)).then(|| {
            format!(
                "{} heard {what} over {seconds:.2} s, not {}'s own clip ({})",
                listener.agent, speaker.agent, speaker.clip
            )
        })
    } else {
        let audible =
            matches!(verdict.classification, Classification::Matched | Classification::Ambiguous);
        audible.then(|| {
            format!("{} heard {what} where {} said nothing", listener.agent, speaker.agent)
        })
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
