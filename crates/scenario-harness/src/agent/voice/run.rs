//! The run's voices: where each binds (an RTP port of its agent's address,
//! even, from [`FIRST_PORT`] up, RFC 3550 §11), the ledger every player is
//! watched by, who hears whom, and what the run's end asserts of it. A run
//! binds nothing here until an agent asks: a run without media opens no
//! media bind, no lane and no player.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use layer_harness::{NetworkTag, Recorder};
use media_harness::player::{Player, PlayerConfig, FRAME_SAMPLES, PTIME};
use media_harness::{reference_clip, ClipName, SendLedger};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{ParanoidSignalingNetwork, RecordingSignalingNetwork, RfcFinding};

use super::judgement::{Hearing, JUDGED_FROM};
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

/// The run's voices as a harness and its agents share them: built at the
/// run's first media bind or player, never for a run that binds none.
pub(crate) struct RunVoices {
    built: OnceLock<Voices>,
    recording: RecordingSignalingNetwork,
    recorder: Recorder,
}

impl RunVoices {
    /// The voices of the run `recording` records on `recorder`, not built.
    pub(crate) fn new(recording: RecordingSignalingNetwork, recorder: Recorder) -> Self {
        Self { built: OnceLock::new(), recording, recorder }
    }

    /// The run's voices, once built.
    pub(crate) fn get(&self) -> Option<&Voices> {
        self.built.get()
    }

    /// The run's voices, built now if they were not.
    pub(crate) fn built(&self) -> &Voices {
        self.built.get_or_init(|| Voices::new(self.recording.clone(), self.recorder.clone()))
    }

    /// Every voice stops sending; nothing when none was built.
    pub(crate) fn quiet(&self) {
        if let Some(voices) = self.get() {
            voices.quiet();
        }
    }

    /// Watch the refused sends of `player`, a simulated party's named
    /// `name`, on the run's ledger.
    pub(crate) fn watch(&self, name: &str, player: &Player) {
        self.built().watch(name, player);
    }

    /// Assert that no player met a refused send but those declared.
    pub(crate) fn check_sends(&self) {
        if let Some(voices) = self.get() {
            voices.check_sends();
        }
    }

    /// [`Voices::misheard_findings`], none when no voice was built.
    pub(crate) fn misheard_findings(&self) -> Vec<RfcFinding> {
        self.get().map(Voices::misheard_findings).unwrap_or_default()
    }

    /// [`Voices::misheard_failure`], `None` when no voice was built.
    pub(crate) fn misheard_failure(&self, run: &str) -> Option<String> {
        self.get()?.misheard_failure(run)
    }
}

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
    fn new(recording: RecordingSignalingNetwork, recorder: Recorder) -> Self {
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
        assert!(
            clock_paused(),
            "{agent} binds media on a clock that is not paused: an agent's media runs on the \
             paused clock only (#[tokio::test(start_paused = true)])"
        );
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

    /// The voice `agent` bound, if it did.
    pub(super) fn voice_of(&self, agent: &str) -> Option<Arc<Voice>> {
        lock(&self.bound).iter().find(|v| v.agent == agent).cloned()
    }

    fn take_port(&self) -> u16 {
        let mut next = lock(&self.next_port);
        let port = *next;
        *next = port.checked_add(2).expect("the run ran out of RTP ports");
        port
    }

    /// `listener` hears `speaker` in the current call of each, judged at the
    /// run's end ([`Hearing::misheard`]).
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
    /// current call or its speaker said its clip twice the length the
    /// judgement asks: a call hung up sooner may be too short to judge.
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
        let enough = JUDGED_FROM.saturating_mul(2);
        for _ in 0..TALK_STEPS {
            let owed = owing.iter().any(|(listener, speaker, due)| {
                speaker.talking()
                    && listener.player.packets_heard() < *due
                    && speaker.said_so_far() < enough
            });
            if !owed {
                return;
            }
            sip_clock::testkit::advance_settled(PTIME).await;
        }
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

    /// The listener judgement ([`Hearing::misheard`]) of each listener in
    /// its call. A gating finding of rule [`LISTENER_RULE`] per listener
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
            format!("[{run}] red because the listener judgement failed:\n{}", wrong.join("\n"))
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

/// Whether the runtime's clock is paused: its instant stays still while the
/// wall clock moves on.
fn clock_paused() -> bool {
    let clock = tokio::time::Instant::now();
    std::thread::sleep(WALL_STEP);
    tokio::time::Instant::now() == clock
}

/// How far the wall clock moves while [`clock_paused`] watches the
/// runtime's.
const WALL_STEP: std::time::Duration = std::time::Duration::from_micros(50);

/// The packets `clip` is said in, one frame each.
fn packets_of(clip: ClipName) -> u64 {
    let packets = reference_clip(clip).len().div_ceil(FRAME_SAMPLES);
    u64::try_from(packets).unwrap_or(u64::MAX)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
