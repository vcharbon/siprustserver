//! A callee that forks (RFC 3261 §12.1.2): each early dialog states its own
//! description, and the relay's callee side is attached to one of them
//! before the answer: the latest that stated one, but that a dialog
//! claiming early media toward the caller (`P-Early-Media: sendrecv` or
//! `sendonly`, RFC 5009) is displaced only by a later claiming one. The 2xx
//! states the winner's. The caller hears the attached dialog only, and her
//! media reaches it alone. Each provisional is reliable (RFC 3262), so a 2xx
//! repeating no description is the answer of its dialog's reliable 183.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Direction, Far,
    Open, Probe, Unreachable,
};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, CallTreatment,
    NewCallRequest, NewCallResponse, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::{stated_by_response, B2buaSut, B2buaSutBuilder};
use media_anchor::RelayAnchor;
use media_harness::player::Player;
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::Side;
use scenario_harness::{ClientInvite, Dialog, Party, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_net::SignalingNetwork;
use tokio::sync::Notify;

use crate::scene::{Anchored, ALICE_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

/// Fork A's media address and fork B's (RFC 5737).
pub const FORK_A: &str = "198.51.100.20:5004";
pub const FORK_B: &str = "198.51.100.21:5006";

/// Fork `tag`'s description, received at `at`.
pub fn answer(tag: &str, at: &str) -> String {
    let at: SocketAddr = at.parse().unwrap();
    format!(
        "v=0\r\no={tag} 2808844564 2808844564 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n",
        ip = at.ip(),
        port = at.port()
    )
}

/// The relay's port, keeping every far address the B2BUA sent it.
struct Recording {
    anchor: RelayAnchor,
    told: Arc<Mutex<Vec<Far>>>,
}

#[async_trait]
impl AnchorPort for Recording {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if let AnchorCommand::Far(far) = command {
            self.told.lock().unwrap().push(far.clone());
        }
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }

    fn learns_sources(&self) -> bool {
        self.anchor.learns_sources()
    }
}

/// A decision engine whose failure consult, where `hold` is set when it is
/// asked, answers only once `answer` is notified; every other consult is the
/// scripted engine's own.
struct Holding {
    inner: ScriptedDecisionEngine,
    hold: Arc<AtomicBool>,
    answer: Arc<Notify>,
}

#[async_trait]
impl CallDecisionEngine for Holding {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.inner.new_call(req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        if self.hold.swap(false, Ordering::SeqCst) {
            self.answer.notified().await;
        }
        self.inner.call_failure(req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }

    async fn call_release(
        &self,
        req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        self.inner.call_release(req).await
    }
}

/// An anchored scene whose relay port keeps the far addresses it was told,
/// alice ringing bob, who forks.
pub struct Forked {
    pub anchored: Anchored,
    told: Arc<Mutex<Vec<Far>>>,
    pub call: ClientInvite,
    pub uas: ServerTxn,
    /// Whether the next failure consult routes the call to bob again; a
    /// scene of [`ringing`](Self::ringing) consults on no failure.
    reroute: Arc<AtomicBool>,
    /// Whether the next failure consult waits for [`dials`](Self::dials).
    hold: Arc<AtomicBool>,
    answer: Arc<Notify>,
}

/// A route to bob at `bob_port` whose failure is consulted.
fn consulted_route(bob_port: u16) -> RouteDecision {
    RouteDecision { callback_context: Some("forked".into()), ..route_to("127.0.0.1", bob_port) }
}

/// What the scene asks of the next failure consult: to route the call
/// again, to wait, and the answer it waits for.
#[derive(Default)]
struct Consult {
    reroute: Arc<AtomicBool>,
    hold: Arc<AtomicBool>,
    answer: Arc<Notify>,
}

impl Forked {
    /// Alice's INVITE offering [`OFFER`] and the reliable provisionals and
    /// early dialog ends she supports (RFC 3262, RFC 6228), at bob.
    pub async fn ringing(name: &str) -> Self {
        Self::ringing_offering(name, OFFER).await
    }

    /// [`ringing`](Self::ringing), alice's INVITE offering `offer`.
    pub async fn ringing_offering(name: &str, offer: &str) -> Self {
        let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
        Self::dialled(name, offer, Consult::default(), route).await
    }

    /// [`ringing`](Self::ringing), the B2BUA the one `build` makes from
    /// bob's port.
    pub async fn ringing_with(name: &str, build: impl FnOnce(u16) -> B2buaSutBuilder) -> Self {
        Self::dialled(name, OFFER, Consult::default(), build).await
    }

    /// [`ringing`](Self::ringing), each failure of a leg consulted: the
    /// consult routes the call to bob again where [`fails`](Self::fails)
    /// asks it, else lets the failure stand.
    pub async fn consulting(name: &str) -> Self {
        Self::consulting_on(name, |recorded| recorded).await
    }

    /// [`consulting`](Self::consulting), the relay binding its ports through
    /// the network `network` makes of the recorded one: a test relay.
    pub async fn consulting_on(
        name: &str,
        network: impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork>,
    ) -> Self {
        let consult = Consult::default();
        let asked = consult.reroute.clone();
        let (hold, answer) = (consult.hold.clone(), consult.answer.clone());
        let route = move |bob_port| {
            let inner = ScriptedDecisionEngine::builder()
                .fallback(move |_| NewCallResponse::Route(consulted_route(bob_port)))
                .on_failure(move |_| match asked.swap(false, Ordering::SeqCst) {
                    true => CallTreatment::Route(consulted_route(bob_port)),
                    false => CallTreatment::Relay { label: None },
                })
                .build();
            B2buaSut::builder(Arc::new(Holding { inner, hold, answer }))
        };
        Self::dialled_on(name, (OFFER, network), consult, route).await
    }

    async fn dialled(
        name: &str,
        offer: &str,
        consult: Consult,
        route: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        Self::dialled_on(name, (offer, |recorded| recorded), consult, route).await
    }

    async fn dialled_on(
        name: &str,
        (offer, network): (
            &str,
            impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork>,
        ),
        Consult { reroute, hold, answer }: Consult,
        route: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        let told = Arc::new(Mutex::new(Vec::new()));
        let kept = told.clone();
        let port = move |anchor| Arc::new(Recording { anchor, told: kept }) as Arc<dyn AnchorPort>;
        let anchored = Anchored::on_network(name, 8, network, port, route).await;
        let scene = &anchored.scene;
        let call = scene
            .alice
            .invite(&scene.bob)
            .with_sdp(offer)
            .with_header("Supported", "100rel, 199")
            .through(scene.b2bua.addr)
            .send()
            .await;
        let uas = scene.bob.receive("INVITE").await;
        Self { anchored, told, call, uas, reroute, hold, answer }
    }

    /// Bob's 486 to the INVITE that rings: on a [`consulting`](Self::consulting)
    /// scene, where `rerouted` the consult dials bob again and his new INVITE
    /// rings, else alice gets the 486.
    pub async fn fails(&mut self, rerouted: bool) {
        match rerouted {
            true => {
                self.fails_consulted().await;
                self.dials().await;
            }
            false => {
                self.uas.respond(486, "Busy Here").await;
                self.anchored.scene.bob.receive("ACK").await;
                self.call.expect(486).await;
                self.anchored.scene.h.advance(HOP).await;
            }
        }
    }

    /// Bob's 486 to the INVITE that rings, on a
    /// [`consulting`](Self::consulting) scene: its consult, which routes the
    /// call to bob again, is pending until [`dials`](Self::dials).
    pub async fn fails_consulted(&mut self) {
        self.reroute.store(true, Ordering::SeqCst);
        self.hold.store(true, Ordering::SeqCst);
        self.uas.respond(486, "Busy Here").await;
        self.anchored.scene.bob.receive("ACK").await;
        self.anchored.scene.h.advance(HOP).await;
    }

    /// The pending consult of [`fails_consulted`](Self::fails_consulted)
    /// answers: bob's new INVITE rings.
    pub async fn dials(&mut self) {
        self.answer.notify_one();
        self.uas = self.anchored.scene.bob.receive("INVITE").await;
        self.anchored.scene.h.advance(HOP).await;
    }

    /// Fork `tag`'s reliable provisional `code` numbered `rseq`, carrying
    /// `sdp` where given and each of `lines`, shown to alice, who PRACKs it.
    pub async fn says(
        &mut self,
        code: u16,
        tag: &str,
        rseq: u32,
        sdp: Option<&str>,
        lines: &[(&str, &str)],
    ) {
        self.says_pracked(code, tag, rseq, sdp, lines, &[]).await;
    }

    /// [`says`](Self::says), bob's 200 to alice's PRACK carrying each of
    /// `pracked`: the tag of the dialog as alice holds it.
    pub async fn says_pracked(
        &mut self,
        code: u16,
        tag: &str,
        rseq: u32,
        sdp: Option<&str>,
        lines: &[(&str, &str)],
        pracked: &[(&str, &str)],
    ) -> String {
        let mut said = self
            .uas
            .respond(code, "Session Progress")
            .with_to_tag(tag)
            .with_header("Require", "100rel")
            .with_header("RSeq", &rseq.to_string());
        for (name, value) in lines {
            said = said.with_header(name, value);
        }
        match sdp {
            Some(sdp) => said.with_sdp(sdp).await,
            None => said.await,
        }
        let shown = self.call.expect(code).await;
        let a_tag = shown.to().tag().expect("an a-facing tag").to_string();
        let rseq = stated_by_response(&shown, "RSeq").expect("alice offered 100rel");
        let rack = format!("{rseq} {} INVITE", Party::Caller.first_cseq());
        let mut prack = self
            .call
            .send_request(InDialogMethod::Prack)
            .with_to_tag(&a_tag)
            .with_rack(&rack)
            .send()
            .await;
        let mut bobs_prack = self.anchored.scene.bob.receive("PRACK").await;
        let mut pracked_ok = bobs_prack.respond(200, "OK");
        for (name, value) in pracked {
            pracked_ok = pracked_ok.with_header(name, value);
        }
        pracked_ok.await;
        prack.expect(200).await;
        self.anchored.scene.h.advance(HOP).await;
        a_tag
    }

    /// Alice's UPDATE with no description in the early dialog she holds as
    /// `a_tag` (RFC 3311), bob's 200 carrying each of `lines`.
    pub async fn updates(&mut self, a_tag: &str, lines: &[(&str, &str)]) {
        let mut update =
            self.call.send_request(InDialogMethod::Update).with_to_tag(a_tag).send().await;
        let mut bobs_update = self.anchored.scene.bob.receive("UPDATE").await;
        let mut answered = bobs_update.respond(200, "OK");
        for (name, value) in lines {
            answered = answered.with_header(name, value);
        }
        answered.await;
        update.expect(200).await;
        self.anchored.scene.h.advance(HOP).await;
    }

    /// Fork `tag` ends its early dialog (RFC 6228), shown to alice.
    pub async fn ends(&mut self, tag: &str) {
        self.uas.respond(199, "Early Dialog Terminated").with_to_tag(tag).await;
        self.call.expect(199).await;
        self.anchored.scene.h.advance(HOP).await;
    }

    /// Fork `tag` answers 200, with `sdp` where given; alice ACKs it.
    pub async fn answers(&mut self, tag: &str, sdp: Option<&str>) -> Dialog {
        let answered = self.uas.respond(200, "OK").with_to_tag(tag);
        match sdp {
            Some(sdp) => answered.with_sdp(sdp).await,
            None => answered.await,
        }
        self.call.expect(200).await;
        let dialog = self.call.ack().await;
        self.anchored.scene.bob.receive("ACK").await;
        self.anchored.scene.h.advance(HOP).await;
        dialog
    }

    /// The far address the relay holds for the callee side.
    pub async fn callee_side(&self) -> Option<SocketAddr> {
        self.anchored.stated(Side::B).await
    }

    /// The far addresses the relay was told so far, each as its side, RTP
    /// address and direction.
    pub fn told(&self) -> Vec<(AnchorSideId, SocketAddr, Direction)> {
        let told = self.told.lock().unwrap();
        told.iter().map(|far| (far.side, far.rtp, far.direction)).collect()
    }

    /// The RTCP address of each far address the relay was told so far, with
    /// its side.
    pub fn told_rtcp(&self) -> Vec<(AnchorSideId, Option<SocketAddr>)> {
        let told = self.told.lock().unwrap();
        told.iter().map(|far| (far.side, far.rtcp)).collect()
    }

    /// `alice` says her clip to side A while each fork of `speaking` says its
    /// own to side B, fork A bob's and fork B charlie's: a fork speaks only
    /// inside its early dialog (RFC 3264 §5). The clip each was judged to
    /// hear meanwhile, alice's first.
    pub async fn exchange(
        &self,
        alice: &Player,
        forks: [&Player; 2],
        speaking: [bool; 2],
    ) -> [Option<ClipName>; 3] {
        let players = [alice, forks[0], forks[1]];
        let before = players.map(|p| p.heard().pcm.len());
        let at = |port| self.anchored.at(port);
        let mut plays = vec![alice.say(reference_clip(ClipName::Alice), at(SIDE_A))];
        let clips = [ClipName::Bob, ClipName::Charlie];
        for ((fork, clip), speaks) in forks.into_iter().zip(clips).zip(speaking) {
            if speaks {
                plays.push(fork.say(reference_clip(clip), at(SIDE_B)));
            }
        }
        self.anchored.scene.h.advance(std::time::Duration::from_secs(2)).await;
        for play in plays {
            play.await.unwrap();
        }
        self.anchored.scene.h.advance(HOP * 2).await;
        let opts = ClassifyOptions::default();
        let mut judged = [None; 3];
        for (at, (player, from)) in players.iter().zip(before).enumerate() {
            let heard = player.heard().pcm;
            let fresh = heard.get(from..).unwrap_or_default();
            if let Some(slot) = judged.get_mut(at) {
                *slot = classify(fresh, &opts).matched;
            }
        }
        judged
    }
}

/// The caller's one stream goes to one early dialog at a time: toward a
/// fork attached again it resumes with the gap of the time another fork
/// was attached, which the media rules read as a sequence gap on the
/// relay; it is waived there, and what each party heard is judged.
fn waive_one_callee_dialog(anchored: &Anchored) {
    let h = &anchored.scene.h;
    let why = "the relay's callee side is attached to one early dialog at a time";
    h.waive(WaiverScope::rule("media-sequence", why).on_party("relay"));
}

/// The three parties' players: alice and the two forks.
async fn players(anchored: &Anchored) -> (Player, Player, Player) {
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let fork_a = anchored.player("fork-a-media", FORK_A).await;
    let fork_b = anchored.player("fork-b-media", FORK_B).await;
    (alice, fork_a, fork_b)
}

/// Two early dialogs, each a reliable 183 with a description; the first
/// answers with a 200 that repeats none. The relay is told the second at its
/// 183, then the first again at the 2xx; at each step the caller hears the
/// attached dialog alone and her media reaches it alone.
#[tokio::test(start_paused = true)]
async fn the_winner_without_a_description_is_stated_again_at_the_2xx() {
    let mut forked = Forked::ringing("anchored-forked-winner-restated").await;
    waive_one_callee_dialog(&forked.anchored);
    let (alice, fork_a, fork_b) = players(&forked.anchored).await;
    let forks = [&fork_a, &fork_b];
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()));
    let heard = forked.exchange(&alice, forks, [true, false]).await;
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None], "fork A attached");

    forked.says(183, "fork-b", 1, Some(&answer("fork-b", FORK_B)), &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_B.parse().unwrap()));
    let heard = forked.exchange(&alice, forks, [true, true]).await;
    assert_eq!(heard, [Some(ClipName::Charlie), None, Some(ClipName::Alice)], "fork B attached");

    let mut dialog = forked.answers("fork-a", None).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()), "the winner's");
    let heard = forked.exchange(&alice, forks, [true, false]).await;
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None], "fork A answered");
    let callee = |at: &str| (AnchorSideId::Callee, at.parse().unwrap(), Direction::SendRecv);
    let told: Vec<_> = forked.told().into_iter().skip(1).collect();
    assert_eq!(told, [callee(FORK_A), callee(FORK_B), callee(FORK_A)]);

    for player in [alice, fork_a, fork_b] {
        player.stop().await;
    }
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// A dialog claiming early media (`sendonly`) stays attached against a later
/// one that claims nothing; the later one claiming takes it; a withdrawal
/// (`inactive`) of the first leaves it; the attached one's 199 falls back to
/// the first.
#[tokio::test(start_paused = true)]
async fn a_claim_is_displaced_only_by_a_later_claim() {
    let mut forked = Forked::ringing("anchored-forked-claims").await;
    let em = |direction| [("P-Early-Media", direction)];
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &em("sendonly")).await;
    forked.says(183, "fork-b", 1, Some(&answer("fork-b", FORK_B)), &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()), "B claims nothing");
    forked.says(180, "fork-b", 2, None, &em("sendrecv")).await;
    assert_eq!(forked.callee_side().await, Some(FORK_B.parse().unwrap()), "B claims later");
    forked.says(180, "fork-a", 2, None, &em("inactive")).await;
    assert_eq!(forked.callee_side().await, Some(FORK_B.parse().unwrap()), "A withdraws");
    forked.ends("fork-b").await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()), "B ends");

    let mut dialog = forked.answers("fork-a", None).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()));
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// A provisional that states nothing new and a 2xx from the attached dialog
/// repeating its description tell the relay nothing more: each side is told
/// once.
#[tokio::test(start_paused = true)]
async fn nothing_unchanged_is_stated_again() {
    let mut forked = Forked::ringing("anchored-forked-nothing-twice").await;
    let described = answer("fork-a", FORK_A);
    forked.says(183, "fork-a", 1, Some(&described), &[]).await;
    forked.says(180, "fork-a", 2, None, &[]).await;
    let mut dialog = forked.answers("fork-a", Some(&described)).await;
    let alice = (AnchorSideId::Caller, ALICE_MEDIA.parse().unwrap(), Direction::SendRecv);
    let fork_a = (AnchorSideId::Callee, FORK_A.parse().unwrap(), Direction::SendRecv);
    assert_eq!(forked.told(), [alice, fork_a]);
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// Fork B's description: its only audio stream refused (port 0, RFC 3264
/// §6).
fn refused_by(tag: &str) -> String {
    format!(
        "v=0\r\no={tag} 2808844564 2808844564 IN IP4 198.51.100.21\r\ns=-\r\n\
         c=IN IP4 198.51.100.21\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n"
    )
}

/// Fork A's 183 states its stream, then fork B's refuses the only audio
/// stream: fork B states no stream, so the relay stays attached to fork A,
/// the caller hears fork A and her media reaches it alone, and the run's
/// media rules hold every party to fork A's answer.
#[tokio::test(start_paused = true)]
async fn a_fork_refusing_the_audio_stream_is_never_attached() {
    let mut forked = Forked::ringing("anchored-forked-refusing").await;
    let (alice, fork_a, fork_b) = players(&forked.anchored).await;
    let forks = [&fork_a, &fork_b];
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    forked.says(183, "fork-b", 1, Some(&refused_by("fork-b")), &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()));
    let heard = forked.exchange(&alice, forks, [true, false]).await;
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None]);

    let mut dialog = forked.answers("fork-a", None).await;
    let alice_side = (AnchorSideId::Caller, ALICE_MEDIA.parse().unwrap(), Direction::SendRecv);
    let fork_a_side = (AnchorSideId::Callee, FORK_A.parse().unwrap(), Direction::SendRecv);
    assert_eq!(forked.told(), [alice_side, fork_a_side]);
    for player in [alice, fork_a, fork_b] {
        player.stop().await;
    }
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
