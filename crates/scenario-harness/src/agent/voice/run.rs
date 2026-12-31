//! The run's voices: where each binds (an RTP port of its agent's address,
//! even, from [`FIRST_PORT`] up, RFC 3550 §11), the ledger every player is
//! watched by, who hears whom, and what the run's end asserts of it. A run
//! binds nothing here until an agent asks: a run without media opens no
//! media bind, no lane and no player.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use layer_harness::{NetworkTag, Recorder};
use media_harness::player::{Player, PlayerConfig, FRAME_SAMPLES, PTIME};
use media_harness::{reference_clip, ClipName, SendLedger};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{ParanoidSignalingNetwork, RecordingSignalingNetwork, RfcFinding};

use super::judgement::{Hearing, JUDGED_FROM};
use super::latency::path_latency;
use super::quality::{Level, ListenerQuality};
use super::secured::SecuredParties;
use super::Voice;

/// The first RTP port a voice binds: the start of the dynamic range RTP
/// is customarily given, far from the ports the canonical descriptions state.
const FIRST_PORT: u16 = 16384;

/// The clips the run's voices say, one each.
const CLIPS: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

/// The rule a listener judgement's figure and its failure are reported
/// under, and a waiver of the judgement names.
pub(super) const LISTENER_RULE: &str = "listener-heard";

/// The rule a listener that heard its speaker degraded is reported under:
/// advisory, it never gates.
pub(super) const LISTENER_DEGRADED: &str = "listener-degraded";

/// The rule a player that refused sends it did not declare is reported
/// under where the run's end collects its findings.
const REFUSED_RULE: &str = "refused-send";

/// The inbound queue bound of a voice's bind.
const QUEUE_MAX: usize = 1024;

/// How long [`Voices::let_talk`] lets a call run at most: three clips.
const TALK_STEPS: usize = 300;

/// The run's voices.
pub(crate) struct Voices {
    recording: RecordingSignalingNetwork,
    recorder: Recorder,
    next_port: Mutex<u16>,
    bound: Mutex<Vec<Arc<Voice>>>,
    hears: Mutex<Vec<Hearing>>,
    sends: SendLedger,
    outside: bool,
    secured: SecuredParties,
}

impl Voices {
    /// The voices of the run `recording` records on `recorder`, bound on
    /// its outside media view where `outside`, those of `secured` secured.
    pub(super) fn new(
        recording: RecordingSignalingNetwork,
        recorder: Recorder,
        outside: bool,
        secured: SecuredParties,
    ) -> Self {
        Self {
            recording,
            recorder,
            next_port: Mutex::new(FIRST_PORT),
            bound: Mutex::default(),
            hears: Mutex::default(),
            sends: SendLedger::default(),
            outside,
            secured,
        }
    }

    /// Bind the voice of `agent` on `ip`: a player at the next RTP port, on a
    /// media bind of the recording laned `<agent>-media`, watched by the
    /// run's ledger, saying the clip of its name when no voice says it yet,
    /// else the first clip no voice of the run says. A run whose media is
    /// inside the recording binds on the paused clock only; one whose media
    /// goes outside it binds on its outside view, on any clock.
    pub(super) async fn bind(&self, agent: &str, ip: std::net::IpAddr) -> Arc<Voice> {
        assert!(
            self.outside || clock_paused(),
            "{agent} binds media on a clock that is not paused: an agent's media runs on the \
             paused clock only (#[tokio::test(start_paused = true)]), unless the run's media \
             goes outside the recording (Harness::media_outside)"
        );
        let clip = {
            let bound = lock(&self.bound);
            let free = |clip: &&ClipName| bound.iter().all(|v| v.clip != **clip);
            let named = CLIPS.iter().filter(free).find(|clip| clip.as_str() == agent);
            *named.or_else(|| CLIPS.iter().find(free)).unwrap_or_else(|| {
                panic!(
                    "{agent} binds media past the run's {} voices: each voice says a reference \
                     clip no other voice of the run says, and there are {} (alice, bob, charlie)",
                    CLIPS.len(),
                    CLIPS.len()
                )
            })
        };
        let at = SocketAddr::new(ip, self.take_port());
        let lane = media_lane(agent);
        self.refuse_taken(&lane);
        self.recorder.register_lane(at, lane.clone(), NetworkTag::Ext);
        let roles = HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let opts = BindUdpOpts::new(at, QUEUE_MAX).with_roles(roles);
        let view = self.secured.view(&self.recording, self.outside);
        let network = ParanoidSignalingNetwork::new(Arc::new(view));
        let endpoint = network
            .bind_udp(opts)
            .await
            .unwrap_or_else(|e| panic!("{agent}'s media bind at {at} failed: {e}"));
        let player = Player::new(endpoint, PlayerConfig::for_address(at))
            .unwrap_or_else(|e| panic!("{agent}'s player: {e}"));
        self.sends.watch(&lane, &player);
        let voice =
            Arc::new(Voice::new(agent.to_string(), clip, at, player, self.recorder.clone()));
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
    /// run's end ([`Hearing::judge`]).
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
    /// judgement asks: a call hung up sooner may be too short to judge. A
    /// packet time is advanced on the paused clock and waited on any other.
    pub(crate) async fn let_talk(&self) {
        let paused = clock_paused();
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
            match paused {
                true => sip_clock::testkit::advance_settled(PTIME).await,
                false => tokio::time::sleep(PTIME).await,
            }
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

    /// Refuse to bind a player or a voice as `name` when a player is
    /// watched or a lane is recorded as it already: they would share a
    /// lane and a ledger entry.
    pub(crate) fn refuse_taken(&self, name: &str) {
        let laned =
            self.recorder.snapshot().lanes.iter().any(|l| l.names.iter().any(|n| n == name));
        assert!(
            !self.sends.watches(name) && !laned,
            "a media player is bound as {name}, a name the run already gives a lane or a player: \
             name each player and each agent's media (<agent>-media) apart"
        );
    }

    /// Assert that no player met a refused send but those declared.
    pub(crate) fn check_sends(&self) {
        self.sends.check();
    }

    /// The players that met a refused send but those declared, each a
    /// gating finding of rule [`REFUSED_RULE`] on the player's lane; the
    /// ledger watches none any more.
    pub(crate) fn refused_findings(&self) -> Vec<RfcFinding> {
        let refused = self.sends.take().into_iter();
        refused
            .map(|r| RfcFinding {
                rule: REFUSED_RULE.to_string(),
                lane: r.name.clone(),
                detail: format!("refused sends: {r}"),
                advisory: false,
                offending: None,
                charged: None,
                counterpart: None,
                at_ms: None,
            })
            .collect()
    }

    /// Declare that the player watched as `name` refuses `count` sends by
    /// the run's end.
    pub(crate) fn declare_refused_as(&self, name: &str, count: u64) {
        self.sends.declare_refused(name, count);
    }

    /// The listener judgement ([`Hearing::judge`]) of each listener in its
    /// call against the `quality` of the agent it is, its path's latency
    /// read off the run's media trace: a finding of rule [`LISTENER_RULE`]
    /// per listener judged, on the listener's media lane, its speaker's the
    /// counterpart, advisory unless the judgement fails the run.
    pub(super) fn judgements(
        &self,
        quality: &dyn Fn(&str) -> ListenerQuality,
    ) -> Vec<(Level, RfcFinding)> {
        let trace = self.recording.media();
        let now_ms = u64::try_from(self.recorder.clock().now_ms()).unwrap_or(0);
        lock(&self.hears)
            .iter()
            .filter_map(|h| {
                let latency = path_latency(&trace, h.speaker.local, h.listener.local);
                let judged = h.judge(&quality(&h.listener.agent), latency, &trace, now_ms)?;
                let finding = RfcFinding {
                    rule: match judged.level {
                        Level::Degraded => LISTENER_DEGRADED,
                        Level::Heard | Level::Fails => LISTENER_RULE,
                    }
                    .to_string(),
                    lane: media_lane(&h.listener.agent),
                    detail: judged.detail,
                    advisory: judged.level != Level::Fails,
                    offending: None,
                    charged: None,
                    counterpart: Some(media_lane(&h.speaker.agent)),
                    at_ms: None,
                };
                Some((judged.level, finding))
            })
            .collect()
    }

    /// Declare that the player of `agent` refuses `count` sends by the run's
    /// end.
    pub(super) fn declare_refused(&self, agent: &str, count: u64) {
        self.sends.declare_refused(&media_lane(agent), count);
    }
}

/// The lane of `agent`'s media bind.
pub(super) fn media_lane(agent: &str) -> String {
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

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
