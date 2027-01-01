//! A relay that answers a call's opening past its bound: the caller is
//! refused, and however the relay's answers and the call's release cross, it
//! is left holding no session. The relay is the double, each request applied
//! and each reply sent when the test says; its first offer's copies are
//! answered from its cache.
//!
//! The caller side is secured: the opening's second step is then an `offer`
//! from the callee side, which makes a session the relay does not hold, one
//! that has no caller's tag.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, MediaSecurity, RelayBounds, Release, SrtpSuite,
};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use media_relay_rtpengine::{RtpenginePort, Settings};
use rtpengine_ng::testkit::Relay;
use scenario_harness::Harness;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use crate::keyed::{line, opening, renewal, security, SESSION};
use crate::relay::{at, Received, BIND, CONTROL, MEDIA};

const ALL: [SrtpSuite; 3] = SrtpSuite::ALL;
const OFFERED: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                     c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 ";
/// Longer than every wait of a command and of a retry after one failure.
const LONG: Duration = Duration::from_secs(3);

/// A caller's offer, secured by SDES or plain.
pub fn offer(is_secured: bool) -> String {
    let key = if is_secured { line(1, ALL[0], 7) } else { String::new() };
    format!("{OFFERED}{} 0\r\n{key}", if is_secured { "RTP/SAVP" } else { "RTP/AVP" })
}

/// The scene `name`: alice's calls routed to bob, anchored on `port` under
/// `bounds`, each side secured where `secured`, the caller's first, says so.
pub async fn anchored(
    name: &str,
    port: Arc<RtpenginePort>,
    bounds: RelayBounds,
    secured: [bool; 2],
) -> B2buaScene {
    let anchor: Arc<dyn AnchorPort> = port;
    let route = |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            let [caller, callee] = secured.map(|is| security(if is { &ALL } else { &[] }));
            route.features.media_security = Some(MediaSecurity { caller, callee });
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).anchor(anchor).relay_bounds(bounds)
    };
    B2buaScene::on_harness(Harness::new(name), route).await
}

/// The relay by hand.
struct ByHand {
    endpoint: Box<dyn UdpEndpoint>,
    relay: Relay,
    started: Instant,
    met: Vec<String>,
}

impl ByHand {
    /// The relay at [`CONTROL`] and the port that drives it.
    async fn new() -> (ByHand, Arc<RtpenginePort>) {
        let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
        let endpoint = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
        let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
        let (port, _reader) = RtpenginePort::start(settings, &*net, 1).await.unwrap();
        let (relay, started, met) = (Relay::default(), Instant::now(), Vec::new());
        (ByHand { endpoint, relay, started, met }, port)
    }

    /// The next request that is no copy of one met, neither applied nor
    /// answered: a `command`.
    async fn next(&mut self, command: &str) -> Received {
        loop {
            let packet = tokio::time::timeout(LONG, self.endpoint.recv()).await;
            let packet = packet.expect("a request").expect("the endpoint open");
            let request = Received { src: packet.src, raw: packet.raw.to_vec() };
            if !self.met.contains(&request.cookie()) {
                self.met.push(request.cookie());
                assert_eq!(request.command(), command);
                return request;
            }
        }
    }

    /// `request` applied, its reply not sent.
    fn applies(&mut self, request: &Received) -> Vec<u8> {
        self.relay.answer(self.started.elapsed(), &request.raw).expect("a request")
    }

    async fn sends(&self, reply: &[u8], request: &Received) {
        self.endpoint.send_to(reply, request.src).await.unwrap();
    }

    async fn answers(&mut self, request: &Received) {
        let reply = self.applies(request);
        self.sends(&reply, request).await;
    }

    /// Every request answered as it comes, until none came for [`LONG`]; no
    /// reply under `lost`, a request's cookie, is sent.
    async fn serves(&mut self, lost: Option<&Received>) {
        while let Ok(packet) = tokio::time::timeout(LONG, self.endpoint.recv()).await {
            let packet = packet.expect("the endpoint open");
            let request = Received { src: packet.src, raw: packet.raw.to_vec() };
            let reply = self.applies(&request);
            if lost.is_none_or(|lost| lost.cookie() != request.cookie()) {
                self.sends(&reply, &request).await;
            }
        }
    }
}

/// A call of a secured caller, refused as the relay did not answer in time.
struct Refused {
    scene: B2buaScene,
    relay: ByHand,
    offer: Received,
    release: Received,
}

impl Refused {
    /// The scene `name`: the opening's first offer and the call's release met,
    /// neither applied.
    async fn new(name: &str) -> Refused {
        Refused::at(name, 0).await
    }

    /// The scene `name`, the opening's first `answered` requests answered in
    /// time: the next of them and the call's release met, neither applied.
    async fn at(name: &str, answered: usize) -> Refused {
        let (mut relay, port) = ByHand::new().await;
        let scene = anchored(name, port, RelayBounds::default(), [true, false]).await;
        let invite = scene.alice.invite(&scene.bob).with_sdp(&offer(true));
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut offer = relay.next("offer").await;
        for _ in 0..answered {
            relay.answers(&offer).await;
            offer = relay.next("offer").await;
        }
        call.expect(503).await;
        let release = relay.next("delete").await;
        settle_until(|| scene.b2bua.is_reaped()).await;
        Refused { scene, relay, offer, release }
    }

    /// The relay, left to answer all, holds no session.
    async fn leaves_nothing(mut self) {
        self.relay.serves(None).await;
        assert_eq!(self.relay.relay.held(), Vec::<String>::new());
        let backlog = self.scene.b2bua.relay_backlog().unwrap();
        assert_eq!((backlog.waiting, backlog.in_flight, backlog.late_opens), (0, 0, 0));
        self.scene.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_opening_answered_as_its_release_waits_at_the_relay_leaves_no_session() {
    let mut refused = Refused::new("late-opening-released-between-its-steps").await;
    let Refused { relay, offer, release, .. } = &mut refused;
    relay.answers(offer).await;
    relay.answers(release).await;
    refused.leaves_nothing().await;
}

/// The session made again is named by the callee's tag alone.
#[tokio::test(start_paused = true)]
async fn an_openings_second_step_applied_after_the_release_leaves_no_session() {
    let mut refused = Refused::at("late-second-step-overtaken", 1).await;
    let Refused { relay, offer, release, .. } = &mut refused;
    relay.answers(release).await;
    relay.answers(offer).await;
    refused.leaves_nothing().await;
}

/// The release overtakes the offer at the relay, which serves its requests on
/// several threads, and is answered.
#[tokio::test(start_paused = true)]
async fn an_opening_applied_after_its_release_leaves_no_session() {
    let mut refused = Refused::new("late-opening-overtaken").await;
    let Refused { relay, offer, release, .. } = &mut refused;
    relay.answers(release).await;
    relay.answers(offer).await;
    refused.leaves_nothing().await;
}

/// The release overtakes the offer, and its answer comes once the opening
/// landed: a release handed over meanwhile is one more, not that one.
#[tokio::test(start_paused = true)]
async fn an_opening_that_lands_while_its_release_awaits_its_answer_leaves_no_session() {
    let mut refused = Refused::new("late-opening-lands-under-its-release").await;
    let Refused { relay, offer, release, .. } = &mut refused;
    let released = relay.applies(release);
    relay.answers(offer).await;
    let until = Instant::now() + Duration::from_millis(300);
    while let Ok(packet) = tokio::time::timeout_at(until, relay.endpoint.recv()).await {
        let packet = packet.expect("the endpoint open");
        let request = Received { src: packet.src, raw: packet.raw.to_vec() };
        if request.cookie() != release.cookie() {
            relay.answers(&request).await;
        }
    }
    relay.sends(&released, release).await;
    refused.leaves_nothing().await;
}

/// The release overtakes the offer, and its answers are lost: sent again under
/// its cookie it would be answered from the relay's cache.
#[tokio::test(start_paused = true)]
async fn an_opening_that_lands_past_a_release_whose_answer_is_lost_leaves_no_session() {
    let mut refused = Refused::new("late-opening-past-a-release-lost").await;
    let Refused { relay, offer, release, .. } = &mut refused;
    relay.applies(release);
    relay.answers(offer).await;
    relay.serves(Some(release)).await;
    refused.leaves_nothing().await;
}

/// The release of a session being renewed overtakes the renewal's offer,
/// which, from the callee side, makes the session again; no answer to it
/// comes. The next release is applied, not answered from the relay's cache.
#[tokio::test(start_paused = true)]
async fn a_release_after_a_renewal_that_made_the_session_again_ends_it() {
    let (mut relay, port) = ByHand::new().await;
    let asked = port.clone();
    let opened = tokio::spawn(async move { asked.open(&opening(&ALL, &[])).await });
    relay.serves(None).await;
    opened.await.unwrap().expect("a grant");
    let asked = port.clone();
    let renewal = renewal(AnchorSideId::Caller, &ALL);
    let renewing = tokio::spawn(async move { asked.renew(&renewal).await });
    let emptied = relay.next("answer").await;
    relay.answers(&emptied).await;
    let offer = relay.next("offer").await;
    let releases = || {
        let asked = port.clone();
        let release = AnchorCommand::Release(Release::new(SESSION));
        tokio::spawn(async move { asked.send(&release).await })
    };
    let first = releases();
    let release = relay.next("delete").await;
    relay.applies(&release);
    relay.answers(&offer).await;
    relay.serves(Some(&release)).await;
    assert!(renewing.await.unwrap().is_err());
    assert!(first.await.unwrap().is_err(), "no answer came");
    let second = releases();
    relay.serves(None).await;
    second.await.unwrap().expect("an answer");
    assert_eq!(relay.relay.held(), Vec::<String>::new());
}
