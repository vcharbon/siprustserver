//! A party over TLS whose connection breaks keeps its call while it is away,
//! and one that never comes back ends it at the expiry (ADR-0094). bob is dialled
//! at the address his name is configured at; a refresh reaches him there or
//! nobody.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine, SipDestination};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::SessionTimers;
use call::{RefreshedBy, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, Harness, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::Transport;
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};

use super::second_invite::TOO_SMALL;
use super::timed::{every, Lines, HE_REFRESHES, RELAY_WINDOW};

mod refreshed_while_away;
mod relayed_to_nobody;

const HOME: &str = "192.0.2.10:5060";
const TLS_HOME: &str = "192.0.2.10:5061";
const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "198.51.100.1:5061";
const CALL_ID: &str = "own-timer-tls@192.0.2.1";
const FROM_TAG: &str = "own-timer-tls-caller";

/// alice over UDP and bob over TLS.
struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    sut: B2buaSut,
    alice: Agent,
    bob: Agent,
}

/// The call up, and when bob's 2xx started his session.
struct Up {
    hers: Dialog,
    his: Dialog,
    call_ref: String,
    started_ms: i64,
}

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

impl Scene {
    /// His side at 600 seconds, hers without a timer.
    async fn new(name: &str) -> Self {
        Self::stating(name, SessionTimers { caller: None, callee: every(600) }).await
    }

    async fn stating(name: &str, timers: SessionTimers) -> Self {
        Self::connecting(name, timers, ALICE, &[TLS_HOME, BOB]).await
    }

    /// alice at `hers`; the addresses of `known` over TLS, any other over UDP.
    async fn connecting(name: &str, timers: SessionTimers, hers: &str, known: &[&str]) -> Self {
        let net = SimulatedSignalingNetwork::new(20);
        let h = Harness::over_connections_of_known_peers_at(name, net.clone(), known);
        let alice = h.agent("alice", hers).await;
        let bob = h.agent("bob", BOB).await;
        let decide = move |_: &_| {
            let (ip, port) = (at(BOB).ip().to_string(), at(BOB).port());
            let mut route = route_to(&ip, port);
            route.destination = SipDestination::new(&ip, port).over(Transport::Tls);
            route.features.session_timers = Some(timers);
            NewCallResponse::Route(route)
        };
        let decision = Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build());
        let sut = B2buaSut::builder(decision)
            .first_home("udp")
            .with_home("tls", TLS_HOME)
            .tune(|c| c.keepalive_interval_sec = 3600)
            .start(&h, "b2bua", HOME)
            .await;
        Self { h, net, sut, alice, bob }
    }

    /// The call, bob's 2xx stating `answered`.
    async fn up(&self, answered: Lines<'_>) -> Up {
        self.up_through(HOME, &[], answered).await
    }

    /// [`up`](Self::up), alice's INVITE stating `asked` and sent to `home`.
    async fn up_through(&self, home: &str, asked: Lines<'_>, answered: Lines<'_>) -> Up {
        let invite = self.alice.invite(&self.bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER_SDP);
        let invite = asked.iter().fold(invite, |i, (name, value)| i.with_header(name, value));
        let mut call = invite.through(at(home)).send().await;
        let mut uas = self.bob.receive("INVITE").await;
        let started_ms = self.sut.clock().now_ms();
        let ok = uas.respond(200, "OK").with_sdp(ANSWER_SDP);
        answered.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
        call.expect(200).await;
        let hers = call.ack().await;
        self.bob.receive("ACK").await;
        let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
        Up { hers, his: uas.dialog(), call_ref, started_ms }
    }

    /// Run the clock to `seconds` after bob's 2xx.
    async fn until(&self, call: &Up, seconds: u64) {
        let at_ms = call.started_ms + i64::try_from(seconds * 1000).expect("an instant");
        let left = u64::try_from(at_ms - self.sut.clock().now_ms()).expect("not yet past");
        self.h.advance(Duration::from_millis(left)).await;
    }

    /// bob's connection breaks and none opens to him.
    fn he_vanishes(&self) {
        assert!(self.net.streams().reset(at(TLS_HOME), at(BOB)) > 0, "he had a connection");
        self.net.streams().set_dial(at(BOB), Dial::Refused);
    }

    /// The requests that found no connection, or were lost with one, used
    /// numbers bob never sees (RFC 3261 §12.2.2).
    fn numbers_are_lost_on_him(&self) {
        self.bob.hand_dialogs_to_driver();
        let why = "the requests between never reached him, which the wire hides";
        self.h.waive(WaiverScope::rule("cseq-in-dialog-order", why).on_party("b2bua/tls"));
    }

    /// A connection opens to bob again.
    fn he_is_back(&self) {
        self.numbers_are_lost_on_him();
        self.net.streams().set_dial(at(BOB), Dial::Answered);
    }

    async fn nobody_hears(&self) {
        let heard = (self.alice.take_queued().await, self.bob.take_queued().await);
        assert!(matches!(heard, (None, None)), "{heard:?}");
    }

    /// bob reads the stack's refresh and answers it 200.
    async fn he_is_refreshed(&self) {
        self.bob.receive("UPDATE").await.respond(200, "OK").await;
        self.h.advance(RELAY_WINDOW).await;
    }

    /// The seconds after bob's 2xx at which his session expires.
    fn expires_at(&self, call: &Up) -> i64 {
        self.leg_expires_at(call, "b-1")
    }

    /// The seconds after bob's 2xx at which the session of `leg_id` expires.
    fn leg_expires_at(&self, call: &Up, leg_id: &str) -> i64 {
        let live = self.sut.live_call(&call.call_ref).expect("the call is live");
        let armed = live
            .timers
            .iter()
            .find(|t| t.leg_id() == Some(leg_id) && *t.timer_type() == TimerType::SessionExpiry);
        (armed.expect("a session runs").fire_at - call.started_ms + 500).div_euclid(1000)
    }

    /// alice is hung up on within a second for the session bob left to expire;
    /// nothing is left of the call, what was held for it included.
    async fn ends_without_him(self) {
        self.h.advance(Duration::from_secs(1)).await;
        self.alice.receive("BYE").await.respond(200, "OK").await;
        settle_until(|| self.sut.is_reaped()).await;
        assert!(self.bob.take_queued().await.is_none(), "nothing reaches him");
        let cdrs = self.sut.cdr_records();
        let ends: Vec<_> = cdrs.iter().filter_map(|c| c.termination.as_ref()).collect();
        let ends: Vec<_> = ends.iter().map(|t| (t.cause, t.by_leg.as_deref())).collect();
        let expired = TerminationCause::Timeout(TimeoutKind::SessionExpired);
        assert_eq!(ends, [(expired, Some("b-1"))]);
        self.finish().await;
    }

    async fn she_hangs_up(self, mut call: Up) {
        hangup(&mut call.hers, &self.bob).await;
        self.finish().await;
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _report = self.h.finish().await;
    }
}

/// The connection breaks with the refresh on its way: nobody is told, so the
/// UPDATE ends at its Timer F alone (ADR-0085 §3), and the next leaves a step
/// later on a connection of its own.
#[tokio::test(start_paused = true)]
async fn a_refresh_lost_with_its_connection_is_sent_again() {
    let s = Scene::new("own-timer-tls-lost-refresh").await;
    let call = s.up(&[]).await;
    s.until(&call, 300).await;
    s.h.advance(Duration::from_millis(30)).await;
    s.nobody_hears().await;
    assert!(s.net.streams().reset(at(TLS_HOME), at(BOB)) > 0, "he had a connection");
    s.numbers_are_lost_on_him();
    s.until(&call, 331).await;
    s.nobody_hears().await;
    s.until(&call, 341).await;
    s.nobody_hears().await;
    s.until(&call, 343).await;
    s.he_is_refreshed().await;
    assert!(matches!(s.expires_at(&call), 910..=912), "{}", s.expires_at(&call));
    s.she_hangs_up(call).await;
}

/// bob is away from 290 seconds to 555, 13 before his session expires: the
/// refresh sent at the next step finds him, and the call goes on past 568.
#[tokio::test(start_paused = true)]
async fn a_party_back_just_before_the_expiry_keeps_its_call() {
    let s = Scene::new("own-timer-tls-back-at-the-last").await;
    let call = s.up(&[]).await;
    s.until(&call, 290).await;
    s.he_vanishes();
    s.until(&call, 555).await;
    s.nobody_hears().await;
    s.he_is_back();
    s.until(&call, 565).await;
    s.he_is_refreshed().await;
    assert!(s.expires_at(&call) > 1120);
    s.until(&call, 600).await;
    s.nobody_hears().await;
    s.she_hangs_up(call).await;
}

/// bob refreshes his own session, and his connection breaks 8 seconds before it
/// expires: his refresh on a new one, 3 seconds before, keeps the call.
#[tokio::test(start_paused = true)]
async fn a_party_that_refreshes_on_a_new_connection_keeps_its_call() {
    let s = Scene::new("own-timer-tls-refreshes-back").await;
    let mut call = s.up(HE_REFRESHES).await;
    s.until(&call, 560).await;
    s.he_vanishes();
    s.until(&call, 565).await;
    let update = call.his.send_request(InDialogMethod::Update).with_header("Supported", "timer");
    let mut refresh = update.with_header("Session-Expires", "600;refresher=uac").send().await;
    refresh.expect(200).await;
    s.nobody_hears().await;
    assert_eq!(s.expires_at(&call), 565 + 568);
    s.net.streams().set_dial(at(BOB), Dial::Answered);
    s.she_hangs_up(call).await;
}

/// bob is gone at 290 seconds and never comes back: whoever was to refresh his
/// session, the call ends at its expiry and not before.
#[tokio::test(start_paused = true)]
async fn a_party_that_never_comes_back_ends_the_call_at_the_expiry() {
    for (name, answered) in
        [("own-timer-tls-gone", &[][..]), ("own-timer-tls-gone-refresher", HE_REFRESHES)]
    {
        let s = Scene::new(name).await;
        let call = s.up(answered).await;
        let refresher = if answered.is_empty() { RefreshedBy::Us } else { RefreshedBy::Peer };
        let live = s.sut.live_call(&call.call_ref).expect("the call is live");
        let running = live.b_legs[0].session_timer.as_ref().and_then(|timer| timer.running);
        assert_eq!(running.map(|r| r.refresher), Some(refresher));
        s.until(&call, 290).await;
        s.he_vanishes();
        s.until(&call, 567).await;
        s.nobody_hears().await;
        s.ends_without_him().await;
    }
}

/// The connection breaks with the last refresh on its way, 8 seconds before the
/// expiry: Timer F is not waited for, the call ends at the expiry.
#[tokio::test(start_paused = true)]
async fn a_refresh_in_flight_puts_no_expiry_off() {
    let s = Scene::new("own-timer-tls-lost-at-the-last").await;
    let call = s.up(&[]).await;
    s.until(&call, 290).await;
    s.he_vanishes();
    s.until(&call, 555).await;
    s.he_is_back();
    s.until(&call, 565).await;
    s.bob.receive("UPDATE").await;
    s.he_vanishes();
    s.until(&call, 567).await;
    s.nobody_hears().await;
    s.ends_without_him().await;
}

/// bob refuses the interval over his connection, then rings and is cancelled:
/// the ACK of the 422, the second INVITE and its CANCEL reach him there.
#[tokio::test(start_paused = true)]
async fn an_invite_dialled_again_over_a_connection_is_cancelled_there() {
    let s = Scene::new("own-timer-tls-second-invite").await;
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(at(HOME));
    let mut call = invite.send().await;
    let mut first = s.bob.receive("INVITE").await;
    first.respond(422, TOO_SMALL).with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    let mut second = s.bob.receive("INVITE").await;
    assert_eq!(second.request().cseq().seq(), 2);
    assert_eq!(second.request().top_via().transport(), "TLS");
    second.respond(180, "Ringing").await;
    call.expect(180).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    let mut cancel = s.bob.receive("CANCEL").await;
    assert_eq!(cancel.request().cseq().seq(), 2);
    cancel.respond(200, "OK").await;
    second.respond(487, "Request Terminated").await;
    assert_eq!(s.bob.receive("ACK").await.request().cseq().seq(), 2);
    assert_eq!(s.net.streams().reset(at(TLS_HOME), at(BOB)), 1, "one connection served it all");
    s.finish().await;
}
