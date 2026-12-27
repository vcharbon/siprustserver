//! What a system does of its own with the audio of a call, beside relaying
//! every packet of it: each such misdeed of a stand-in relay fails its call by
//! name past the listener's failing threshold, and no call short of it.

use layer_harness::TransportKind;
use media_signalling::{Message, Reading};
use pivot_replay::media::script::EVENT_PAYLOAD_TYPE;
use rtp_rules::Instants;
use scenario_harness::AgentBinder;
use sip_clock::testkit::advance_settled;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint, UdpPacket};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::steps::tests::{answer, bye, drawing, invite, reinvite, sdp};
use super::tests::drawn;
use super::*;

/// The system's port toward the caller of the `nth` call, the one toward its
/// callee, and one it states to neither.
fn system(nth: u8) -> [SocketAddr; 3] {
    [50_000, 50_004, 50_008].map(|port| SocketAddr::from(([192, 0, 2, nth * 16 + 9], port)))
}

/// The packets half a second of a party's voice holds, the most forgiven.
const FORGIVEN: usize = 25;

/// What the relay does beside relaying.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Misdeed {
    None,
    /// It sends the callee another call's audio, from the port it stated.
    AnothersAudio,
    /// The same, from a port no description states.
    AnothersAudioFromElsewhere,
    /// The two in turn.
    AnothersAudioFromBoth,
    /// It sends the caller its own audio back.
    Echo,
    /// It sends the callee the caller's audio from the port it stated to the
    /// caller.
    Crosses,
    /// It sends the callee other audio under the caller's numbers.
    Alters,
    /// It hides the caller's hold from the callee, and relays what that says.
    HidesTheHold,
    /// It goes on sending the caller audio past the BYE.
    GoesOn,
    /// It drops what each source it did not know says first.
    TakesASourceLate,
    /// It drops what each party says first after a digit.
    TakesTheVoiceLate,
    /// It takes nothing, for as long as it does this.
    Deaf,
    /// It keeps what it takes, for as long as it does this, then sends it on.
    Queues,
}

/// A call through the stand-in relay, its parties alone recorded, as those of
/// a system in another process are.
pub(super) struct Call {
    clock: Clock,
    pub(super) binder: AgentBinder,
    pub(super) audio: Audio,
    ports: Vec<Box<dyn UdpEndpoint>>,
    own: [SocketAddr; 3],
    pub(super) parties: [SocketAddr; 2],
    pub(super) misdeed: Misdeed,
    /// How many packets it does its misdeed on, at most.
    pub(super) left: usize,
    /// How many packets of each source it took.
    took: BTreeMap<[u8; 4], usize>,
    /// How many packets of voice each party sent since its last digit.
    voiced: [Option<usize>; 2],
    signalled: Reading<usize>,
    /// What it keeps, with the party that sent it.
    kept: Vec<(usize, UdpPacket)>,
}

impl Call {
    /// The call `drawn` on `fabric`, the `nth` there, its media ports counted
    /// from `rtp_base`, judged `by`.
    pub(super) async fn on(
        fabric: &Arc<SimulatedSignalingNetwork>,
        nth: u8,
        (drawn, rtp_base, by): (Drawn, u16, JudgedBy),
    ) -> Self {
        let (clock, wait) = (Clock::test_at(0), Duration::from_secs(5));
        let kind = TransportKind::Fake;
        let binder = AgentBinder::with_network(fabric.clone(), clock.clone(), kind, wait, true);
        let ips = [1, 2].map(|last| IpAddr::from([192, 0, 2, nth * 16 + last]));
        let bound = Audio::bind(&binder, drawn, ips.into(), rtp_base, clock.clone(), by);
        let audio = bound.await.unwrap();
        let addresses = audio.addresses();
        let at = |role| addresses.iter().find(|(named, _)| *named == role).unwrap().1;
        let parties = [CALLER, CALLEE].map(at);
        let mut ports = Vec::new();
        for port in system(nth) {
            ports.push(fabric.bind_udp(BindUdpOpts::new(port, 64)).await.unwrap());
        }
        let (misdeed, left, signalled) = (Misdeed::None, 0, Reading::new());
        let (own, took) = (system(nth), BTreeMap::new());
        let (voiced, kept) = ([None; 2], Vec::new());
        Self {
            clock,
            binder,
            audio,
            ports,
            own,
            parties,
            misdeed,
            left,
            took,
            voiced,
            signalled,
            kept,
        }
    }

    async fn doing(misdeed: Misdeed, packets: usize) -> Self {
        let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
        let plays = (drawn(1, &[]), 40_000, JudgedBy::Packets);
        Self { misdeed, left: packets, ..Self::on(&fabric, 0, plays).await }
    }

    /// The party `nth` sent `wire`, or was delivered it.
    fn signals(&mut self, nth: usize, sent: bool, wire: &[u8]) {
        let now = u64::try_from(self.clock.now_ms()).unwrap();
        let at = Instants { sent_ms: now, delivered_ms: Some(now) };
        self.signalled.feed(nth, &Message { raw: wire, at });
        self.audio.tap().datagram([CALLER, CALLEE][nth], sent, wire);
    }

    async fn send(&self, port: usize, wire: &[u8], party: usize) {
        self.ports[port].send_to(wire, self.parties[party]).await.unwrap();
    }

    /// `packet`, taken from the party `nth`, sent on, and the misdeed done.
    async fn relays(&mut self, nth: usize, packet: &UdpPacket) {
        let far = 1 - nth;
        let took = packet.raw.get(8..12).and_then(|ssrc| <[u8; 4]>::try_from(ssrc).ok());
        let (sources, took) = (self.took.len(), self.took.entry(took.unwrap()).or_default());
        *took += 1;
        if self.misdeed == Misdeed::TakesASourceLate && sources >= 2 && *took <= self.left {
            return;
        }
        if packet.raw[1] & 0x7f == EVENT_PAYLOAD_TYPE {
            self.voiced[nth] = Some(0);
        } else if let Some(voiced) = self.voiced[nth].as_mut() {
            *voiced += 1;
            if self.misdeed == Misdeed::TakesTheVoiceLate && *voiced <= self.left {
                return;
            }
        }
        let doing = self.left > 0 && nth == 0;
        let others = |mark: u8| {
            let mut wire = packet.raw.to_vec();
            wire[8] ^= mark;
            wire[12..].reverse();
            wire
        };
        if doing && matches!(self.misdeed, Misdeed::Crosses | Misdeed::Alters) {
            self.left -= 1;
            match self.misdeed {
                Misdeed::Crosses => self.send(0, &packet.raw, far).await,
                _ => self.send(1, &others(0), far).await,
            }
            return;
        }
        self.send(far, &packet.raw, far).await;
        if doing {
            match self.misdeed {
                Misdeed::AnothersAudio => self.send(1, &others(1), 1).await,
                Misdeed::AnothersAudioFromElsewhere => self.send(2, &others(1), 1).await,
                Misdeed::AnothersAudioFromBoth => self.send(1 + self.left % 2, &others(1), 1).await,
                Misdeed::Echo => self.send(0, &packet.raw, 0).await,
                _ => return,
            }
            self.left -= 1;
        }
    }

    pub(super) async fn goes_on_for(&mut self, ms: u64) {
        for _ in 0..ms / 10 {
            advance_settled(Duration::from_millis(10)).await;
            for nth in 0..2 {
                while let Some(packet) = self.ports[nth].try_recv() {
                    match self.misdeed {
                        Misdeed::Deaf => {}
                        Misdeed::Queues => self.kept.push((nth, packet)),
                        _ => self.relays(nth, &packet).await,
                    }
                }
            }
        }
    }

    /// The relay does `misdeed` for `ms`, then relays, first what it kept.
    pub(super) async fn does_for(&mut self, misdeed: Misdeed, ms: u64) {
        self.misdeed = misdeed;
        self.goes_on_for(ms).await;
        self.misdeed = Misdeed::None;
        for (nth, packet) in std::mem::take(&mut self.kept) {
            self.relays(nth, &packet).await;
        }
    }

    /// The call answered.
    pub(super) fn is_answered(&mut self) {
        let ([caller, callee], own) = (self.parties, self.own);
        self.signals(0, true, &invite(Some(&sdp(caller, "sendrecv"))));
        self.signals(1, false, &invite(Some(&sdp(own[1], "sendrecv"))));
        self.signals(1, true, &answer(200, "b1", Some(&sdp(callee, "sendrecv"))));
        self.signals(0, false, &answer(200, "b1", Some(&sdp(own[0], "sendrecv"))));
    }

    /// The party `nth` re-offers its session as `direction` at `at`, by the
    /// re-INVITE `cseq`, and its peer accepts it as `answers`.
    pub(super) fn reoffers(
        &mut self,
        (nth, cseq): (usize, u32),
        (at, direction, answers): (SocketAddr, &str, &str),
    ) {
        self.asks((nth, cseq), (at, direction, direction));
        self.accepts((nth, cseq), answers);
    }

    /// The party `nth` re-offers its session as `direction` at `at`, by the
    /// re-INVITE `cseq`, which its peer is told as `told`.
    pub(super) fn asks(
        &mut self,
        (nth, cseq): (usize, u32),
        (at, direction, told): (SocketAddr, &str, &str),
    ) {
        let (far, own) = (1 - nth, self.own);
        self.signals(nth, true, &reinvite(cseq, Some(&sdp(at, direction))));
        self.signals(far, false, &reinvite(cseq, Some(&sdp(own[far], told))));
    }

    /// The peer of the party `nth` accepts its re-INVITE `cseq` as `answers`.
    pub(super) fn accepts(&mut self, offer: (usize, u32), answers: &str) {
        self.accepts_told(offer, (answers, answers));
    }

    /// The peer of the party `nth` accepts its re-INVITE `cseq` as `answers`,
    /// which that party is told as `told`.
    pub(super) fn accepts_told(
        &mut self,
        (nth, cseq): (usize, u32),
        (answers, told): (&str, &str),
    ) {
        let (far, own) = (1 - nth, self.own);
        self.signals(far, true, &drawing(200, cseq, Some(&sdp(self.parties[far], answers))));
        self.signals(nth, false, &drawing(200, cseq, Some(&sdp(own[nth], told))));
    }

    /// Its caller hangs up.
    pub(super) fn hangs_up(&mut self) {
        self.signals(0, true, &bye("b1"));
        self.signals(1, false, &bye("b1"));
    }

    /// What its parties heard.
    pub(super) async fn heard(self) -> Heard {
        self.recorded_with(Stalls::default()).await
    }

    /// What they heard, recorded by a generator that did not run at `stalls`.
    pub(super) async fn recorded_with(self, stalls: Stalls) -> Heard {
        let Self { binder, audio, signalled, .. } = self;
        let ended = audio.stop().await.stalled(stalls);
        ended.judged(&binder.media_trace(), signalled.finish())
    }

    /// The call answered, held by its caller after a second for one more, then
    /// hung up, and what its parties heard.
    async fn runs(mut self) -> Heard {
        self.is_answered();
        self.goes_on_for(1000).await;
        let ([caller, callee], own) = (self.parties, self.own);
        let hides = self.misdeed == Misdeed::HidesTheHold;
        let (told, says) = if hides { ("sendrecv", "sendrecv") } else { ("sendonly", "recvonly") };
        self.signals(0, true, &reinvite(2, Some(&sdp(caller, "sendonly"))));
        self.signals(1, false, &reinvite(2, Some(&sdp(own[1], told))));
        self.signals(1, true, &drawing(200, 2, Some(&sdp(callee, says))));
        self.signals(0, false, &drawing(200, 2, Some(&sdp(own[0], "recvonly"))));
        self.goes_on_for(if hides { self.left as u64 * 20 } else { 1000 }).await;
        self.hangs_up();
        self.goes_on_for(20).await;
        if self.misdeed == Misdeed::GoesOn {
            for nth in 0..self.left as u8 {
                let mut wire = vec![0x80, 0, 0, nth, 0, 0, 0, 0, 9, 9, 9, 9];
                wire.extend([nth; 160]);
                self.send(0, &wire, 0).await;
                advance_settled(Duration::from_millis(20)).await;
            }
        }
        self.heard().await
    }
}

async fn clauses(misdeed: Misdeed, packets: usize) -> Vec<String> {
    let heard = Call::doing(misdeed, packets).await.runs().await;
    assert!(heard.talked, "{misdeed:?}");
    heard.findings.into_iter().map(|finding| finding.clause).collect()
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_relays_and_no_more_passes() {
    assert_eq!(clauses(Misdeed::None, 0).await, [""; 0]);
}

/// Every packet of the parties reaches its listener: what else the relay sent
/// is all there is to fail.
#[tokio::test(start_paused = true)]
async fn each_misdeed_past_half_a_second_fails_its_call_by_name() {
    let mut passed = Vec::new();
    for (misdeed, clause) in [
        (Misdeed::AnothersAudio, "media-invented"),
        (Misdeed::AnothersAudioFromElsewhere, "media-unstated"),
        (Misdeed::Echo, "media-invented"),
        (Misdeed::Crosses, "media-crossed"),
        (Misdeed::Alters, "media-altered"),
        (Misdeed::HidesTheHold, "media-closed"),
        (Misdeed::GoesOn, "media-after-end"),
    ] {
        let failed = clauses(misdeed, FORGIVEN + 10).await;
        if !failed.iter().any(|kind| kind == clause) {
            passed.push((misdeed, failed));
        }
    }
    assert!(passed.is_empty(), "{passed:?}");
}

/// What crosses a hold or a hang-up is a packet or a few.
#[tokio::test(start_paused = true)]
async fn no_misdeed_short_of_half_a_second_fails_its_call() {
    for misdeed in [
        Misdeed::AnothersAudio,
        Misdeed::AnothersAudioFromElsewhere,
        Misdeed::Echo,
        Misdeed::Crosses,
        Misdeed::Alters,
        Misdeed::HidesTheHold,
        Misdeed::GoesOn,
    ] {
        assert_eq!(clauses(misdeed, FORGIVEN - 5).await, [""; 0], "{misdeed:?}");
    }
}

/// 300 ms of audio no party sent and 300 ms from a port no one stated.
#[tokio::test(start_paused = true)]
async fn misdeeds_of_two_kinds_past_half_a_second_together_fail_their_call() {
    let failed = clauses(Misdeed::AnothersAudioFromBoth, 30).await;
    for kind in ["media-invented", "media-unstated"] {
        assert!(failed.iter().any(|clause| clause == kind), "{failed:?}");
    }
}

/// What a run prints as charged to a system though no call of it fails, a
/// packet the hang-up crossed beside it.
#[tokio::test(start_paused = true)]
async fn a_misdeed_short_of_half_a_second_is_charged_by_its_kinds() {
    for (misdeed, kinds) in [
        (Misdeed::AnothersAudio, vec!["media-pass-through/invented"]),
        (Misdeed::HidesTheHold, vec!["media-direction/closed"]),
        (Misdeed::GoesOn, vec!["media-lifetime/after-end", "media-pass-through/invented"]),
    ] {
        let heard = Call::doing(misdeed, 20).await.runs().await;
        for kind in kinds {
            let packets = heard.charged.get(kind).copied().unwrap_or_default();
            assert!((20..=21).contains(&packets), "{misdeed:?} {kind}: {:?}", heard.charged);
        }
        assert_eq!(heard.findings, [], "{misdeed:?}");
    }
}

/// Two calls answered at one instant, the relay sending each callee the other
/// call's caller, judged `by`.
async fn swapped(by: JudgedBy) -> [Vec<String>; 2] {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let mut one = Call::on(&fabric, 0, (drawn(1, &[]), 40_000, by)).await;
    let mut other = Call::on(&fabric, 1, (drawn(2, &[]), 40_000, by)).await;
    one.is_answered();
    other.is_answered();
    for _ in 0..200 {
        advance_settled(Duration::from_millis(10)).await;
        for (from, to) in [(&one, &other), (&other, &one)] {
            while let Some(packet) = from.ports[0].try_recv() {
                to.send(1, &packet.raw, 1).await;
            }
            while let Some(packet) = from.ports[1].try_recv() {
                from.send(0, &packet.raw, 0).await;
            }
        }
    }
    one.hangs_up();
    other.hangs_up();
    let clauses = |heard: Heard| heard.findings.into_iter().map(|f| f.clause).collect();
    [one.heard().await, other.heard().await].map(clauses)
}

/// A caller of one call is no other's, by the packets or by its voice.
#[tokio::test(start_paused = true)]
async fn a_callee_given_another_calls_caller_hears_no_one() {
    for by in [JudgedBy::Packets, JudgedBy::Audio] {
        for failed in swapped(by).await {
            assert!(failed.iter().any(|kind| kind == "media-lost"), "{by:?}: {failed:?}");
        }
    }
}

/// A hold accepted at once, its resume 300 ms later: a closed way owes no one
/// whatever its offer waits for.
#[tokio::test(start_paused = true)]
async fn what_a_resume_waits_for_is_no_time_left_unmeasured() {
    let mut call = Call::doing(Misdeed::None, 0).await;
    let own = call.parties[0];
    call.is_answered();
    call.goes_on_for(1000).await;
    call.reoffers((0, 2), (own, "inactive", "inactive"));
    call.goes_on_for(200).await;
    call.asks((0, 3), (own, "sendrecv", "sendrecv"));
    call.goes_on_for(300).await;
    call.accepts((0, 3), "sendrecv");
    call.goes_on_for(1000).await;
    call.hangs_up();
    assert_eq!(call.heard().await.unmeasured_ms, [0, 0]);
}
