//! A refresh nobody answers, or that reaches nobody, ends no call: it is sent
//! again until the expiry does (ADR-0094, D1).

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine, SipDestination};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::SessionTimers;
use call::{TerminationCause, TimeoutKind, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, WaiverScope};
use sip_message::Transport;
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};

use super::timed::{due_in, every, hung_up_on, we_refresh_bob, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);
/// Past Timer F, 64·T1 (RFC 3261 §17.1.2.2), and short of the step after it.
const PAST_TIMER_F: Duration = Duration::from_secs(33);
/// The rest of the ten seconds between a refresh given up on and the next.
const REST_OF_THE_STEP: Duration = Duration::from_secs(9);

/// bob answers no copy of one refresh and takes the next: no BYE at Timer F,
/// and the session runs again.
#[tokio::test(start_paused = true)]
async fn a_silent_refresh_is_sent_again() {
    let (s, mut call) = we_refresh_bob("own-timer-refresh-silent").await;
    s.h.advance(HALF).await;
    let lost = s.bob.receive("UPDATE").await.request().cseq().seq();
    s.h.advance(PAST_TIMER_F).await;
    s.bob.drain_tu().await;
    assert!(s.alice.take_queued().await.is_none(), "no BYE at Timer F");
    s.h.advance(REST_OF_THE_STEP).await;
    let mut again = s.bob.receive("UPDATE").await;
    assert!(again.request().cseq().seq() > lost, "a refresh of its own");
    again.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(568));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob answers no refresh at all: the call ends at its expiry, seven
/// refreshes having left.
#[tokio::test(start_paused = true)]
async fn a_party_silent_for_good_ends_the_call_at_the_expiry() {
    let (s, _call) = we_refresh_bob("own-timer-refresh-gone").await;
    s.h.advance(HALF).await;
    let mut asked = std::collections::BTreeSet::new();
    for _ in 0..26 {
        s.h.advance(Duration::from_secs(10)).await;
        assert!(s.alice.take_queued().await.is_none(), "the call stands until its expiry");
        while let Some(message) = s.bob.take_queued().await {
            let sip_message::SipMessage::Request(req) = message else { panic!("{message:?}") };
            assert_eq!(req.method().as_str(), "UPDATE");
            asked.insert(req.cseq().seq());
        }
    }
    assert_eq!(asked.len(), 7, "one refresh each 42 seconds: {asked:?}");
    s.h.advance(Duration::from_secs(7)).await;
    s.bob.drain_tu().await;
    s.h.advance(Duration::from_secs(1)).await;
    assert_eq!(hung_up_on(&s).await, TerminationCause::Timeout(TimeoutKind::SessionExpired));
    let _report = s.finish().await;
}

const HOME_UDP: &str = "192.0.2.10:5060";
const HOME_TCP: &str = "192.0.2.10:5070";
const ON_UDP: &str = "192.0.2.1:5060";
const ON_TCP: &str = "198.51.100.1:5060";

/// bob's connection is gone at 290 seconds and none opens until 340: every
/// refresh between reaches nobody, the call stands, and the first one after he
/// is back refreshes it. The numbers those used are missing at bob (RFC 3261
/// §12.2.2), which his own dialog table would refuse.
#[tokio::test(start_paused = true)]
async fn a_refresh_reaching_nobody_is_sent_again() {
    let net = SimulatedSignalingNetwork::new(50);
    let h = Harness::over_connections_at("own-timer-unreachable", net.clone(), &[HOME_TCP, ON_TCP]);
    let alice = h.agent("alice", ON_UDP).await;
    let bob = h.agent("bob", ON_TCP).await;
    let decide = |_: &_| {
        let peer: std::net::SocketAddr = ON_TCP.parse().expect("an address");
        let to = SipDestination::new(peer.ip().to_string(), peer.port()).over(Transport::Tcp);
        let mut route = route_to(&to.host, to.port());
        route.destination = to;
        route.features.session_timers = Some(SessionTimers { caller: None, callee: every(600) });
        NewCallResponse::Route(route)
    };
    let decision = Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build());
    let sut = B2buaSut::builder(decision)
        .first_home("udp")
        .with_home("tcp", HOME_TCP)
        .tune(|c| c.keepalive_interval_sec = 3600)
        .start(&h, "b2bua", HOME_UDP)
        .await;

    let through = HOME_UDP.parse().expect("an address");
    let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).through(through).send().await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(290)).await;
    let (home, peer) = (HOME_TCP.parse().expect("an address"), bob.addr());
    net.streams().reset(home, peer);
    net.streams().set_dial(peer, Dial::Refused);
    h.advance(Duration::from_secs(50)).await;
    let heard = (alice.take_queued().await, bob.take_queued().await);
    assert!(matches!(heard, (None, None)), "he hears nothing and she no BYE: {heard:?}");
    assert!(!sut.is_reaped(), "the call stands");

    bob.hand_dialogs_to_driver();
    let why = "the refreshes between found no connection to leave on, which the wire does not show";
    h.waive(WaiverScope::rule("cseq-in-dialog-order", why).on_party("b2bua/tcp"));
    net.streams().set_dial(peer, Dial::Answered);
    h.advance(Duration::from_secs(10)).await;
    bob.receive("UPDATE").await.respond(200, "OK").await;
    h.advance(Duration::from_secs(290)).await;
    assert!(alice.take_queued().await.is_none(), "past the expiry the first 2xx gave");
    hangup(&mut dialog, &bob).await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    let _report = h.finish().await;
}
