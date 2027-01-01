//! What the stack refuses of a party's session timer on a side it runs one
//! on, and what it serves there.

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua_harness::{settle_until, B2buaScene};
use call::features::{RelayFirst18xStrategy, SessionTimer};
use call::{RefreshedBy, TerminationCause, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{
    asks, due_in, every, invite, offers, reinvite, routed, runs, scene, states, up, HE_REFRESHES,
    RELAY_WINDOW, SHE_REFRESHES,
};

/// alice's side accepts no interval under 300 seconds: her INVITE asking 120
/// is refused 422 stating it, bob not dialled, and her retry at it sets up.
/// Her re-INVITE and her UPDATE asking 120 meet the same floor, bob reads
/// neither, and the session goes on to the expiry it had.
#[tokio::test(start_paused = true)]
async fn a_request_below_the_sides_floor_draws_422() {
    let floor = Some(SessionTimer { interval_sec: 600, min_se_sec: 300 });
    let s = scene("own-timer-floor", floor, every(600)).await;
    let too_small = [("Supported", "timer"), ("Session-Expires", "120;refresher=uac")];

    let mut refused =
        invite(&s, &too_small).identity("own-timer-low@127.0.0.1", "low").send().await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "nobody is dialled");
    let refusal = refused.expect(422).await;
    assert_eq!(states(&refusal, HeaderName::MinSe), ["300"]);
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let cause = s.b2bua.cdr_records()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::Admission));

    let retried =
        [("Supported", "timer"), ("Session-Expires", "300;refresher=uac"), ("Min-SE", "300")];
    let mut call = up(&s, &retried, HE_REFRESHES).await;
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["300;refresher=uac"]);
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(268));

    s.h.advance(std::time::Duration::from_secs(100)).await;
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        let request = call.alice.send_request(method);
        let request = too_small.iter().fold(request, |r, (n, v)| r.with_header(n, v));
        let mut refresh = request.send().await;
        let refusal = refresh.expect(422).await;
        assert_eq!(states(&refusal, HeaderName::MinSe), ["300"]);
        s.h.advance(RELAY_WINDOW).await;
        assert!(s.bob.take_queued().await.is_none(), "bob reads nothing of {method:?}");
    }
    assert_eq!(runs(&s, "a"), Some((300, RefreshedBy::Peer)));
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(167));

    s.hangup(&mut call.alice).await;
    settle_until(|| s.b2bua.cdr_records().len() == 2).await;
    let _report = s.finish().await;
}

/// alice asks 120 seconds of a side that accepts none under 300, and names no
/// `timer`: a 422 is none she could act on (RFC 4028 §8.1), so her session runs at the
/// floor, the stack refreshing it.
#[tokio::test(start_paused = true)]
async fn a_request_below_the_sides_floor_without_timer_runs_at_the_floor() {
    let floor = Some(SessionTimer { interval_sec: 600, min_se_sec: 300 });
    let s = scene("own-timer-floor-raised", floor, every(600)).await;
    let mut call = up(&s, &[("Session-Expires", "120")], HE_REFRESHES).await;
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["300;refresher=uas"]);
    assert_eq!(states(&call.at_alice, HeaderName::Require), [""; 0]);
    assert_eq!(runs(&s, "a"), Some((300, RefreshedBy::Us)));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob refuses a relayed re-INVITE's interval, which alice never asked: she
/// is told to try again, and the next one asks him his floor.
#[tokio::test(start_paused = true)]
async fn a_422_to_a_relayed_reinvite_is_retried_at_the_peers_floor() {
    let s = scene("own-timer-relayed-422", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;

    let mut refresh =
        call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP).send().await;
    let mut taken = s.bob.receive("INVITE").await;
    assert_eq!(asks(taken.request(), HeaderName::SessionExpires), ["600;refresher=uas"]);
    taken.respond(422, "Session Interval Too Small").with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    let told = refresh.expect(500).await;
    assert_eq!(states(&told, HeaderName::RetryAfter), ["1"]);
    assert!(states(&told, HeaderName::MinSe).is_empty());

    s.h.advance(std::time::Duration::from_secs(1)).await;
    let answered = [("Require", "timer"), ("Session-Expires", "1200;refresher=uas")];
    let (at_bob, _) = reinvite(&mut call.alice, &s.bob, &[], &answered).await;
    assert_eq!(asks(&at_bob, HeaderName::SessionExpires), ["1200;refresher=uas"]);
    assert_eq!(asks(&at_bob, HeaderName::MinSe), ["1200"]);
    assert_eq!(runs(&s, "b-1"), Some((1200, RefreshedBy::Peer)));

    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

const SHE_REQUIRES: &[(&str, &str)] =
    &[("Supported", "timer"), ("Require", "timer"), ("Session-Expires", "600;refresher=uac")];

/// alice requires the timer her side runs: the stack serves it, under a
/// strategy that keeps the parties' own off bob's leg too, on her INVITE and
/// on her re-INVITE.
#[tokio::test(start_paused = true)]
async fn a_required_timer_is_served_where_the_side_runs_one() {
    let s = B2buaScene::with_b2bua("own-timer-required", |bob| {
        routed(bob, (every(600), None), |route| {
            let promoting = route_to_with_18x("", 0, RelayFirst18xStrategy::PromotePemTo200);
            route.features.relay_first_18x_to_180 = promoting.features.relay_first_18x_to_180;
        })
    })
    .await;
    let mut call = up(&s, SHE_REQUIRES, &[]).await;
    assert!(asks(&call.at_bob, HeaderName::Require).is_empty());
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uac"]);

    let (at_bob, settled) = reinvite(&mut call.alice, &s.bob, SHE_REQUIRES, &[]).await;
    assert!(asks(&at_bob, HeaderName::Require).is_empty());
    assert_eq!(states(&settled, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(states(&settled, HeaderName::Require), ["timer"]);

    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// Nobody serves a timer required on the side the decision states none for,
/// though the other side runs one: 420, on alice's INVITE before anyone is
/// dialled and on bob's re-INVITE, which alice never reads.
#[tokio::test(start_paused = true)]
async fn a_timer_required_on_the_unstated_side_is_refused() {
    let s = scene("own-timer-required-caller", None, every(600)).await;
    let mut call = invite(&s, SHE_REQUIRES).send().await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "nobody is dialled");
    let refusal = call.expect(420).await;
    assert_eq!(states(&refusal, HeaderName::Unsupported), ["timer"]);
    let _report = s.finish().await;

    let s = scene("own-timer-required-callee", every(600), None).await;
    let mut call = up(&s, SHE_REFRESHES, &[]).await;
    let request = call.bob.send_request(InDialogMethod::Invite).with_sdp(ANSWER_SDP);
    let request = SHE_REQUIRES.iter().fold(request, |r, (n, v)| r.with_header(n, v));
    let mut refresh = request.send().await;
    let refusal = refresh.expect(420).await;
    assert_eq!(states(&refusal, HeaderName::Unsupported), ["timer"]);
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.alice.take_queued().await.is_none(), "alice reads nothing of it");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// alice's UPDATE requiring the timer in the early dialog the stack masks is
/// answered here: 200, and no session runs before her INVITE's 2xx, whose own
/// ask starts one.
#[tokio::test(start_paused = true)]
async fn an_early_update_requiring_the_timer_is_served_and_starts_none() {
    let s = B2buaScene::with_b2bua("own-timer-early-update", |bob| {
        routed(bob, (every(600), every(600)), |route| {
            let masking = route_to_with_18x("", 0, RelayFirst18xStrategy::FakePrack);
            route.features.relay_first_18x_to_180 = masking.features.relay_first_18x_to_180;
        })
    })
    .await;
    let asked = [("Supported", "100rel, timer"), ("Session-Expires", "600;refresher=uac")];
    let mut call = invite(&s, &asked).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER_SDP).await;
    let bare180 = call.expect(180).await;
    let tag = bare180.to().tag().expect("a To tag on the bare 180").to_string();
    let mut prack = s.bob.receive("PRACK").await;
    assert!(offers(prack.request()), "every request on the leg names the timer");
    prack.respond(200, "OK").await;

    let request = call.send_request(InDialogMethod::Update).with_to_tag(&tag);
    let request = SHE_REQUIRES.iter().fold(request, |r, (n, v)| r.with_header(n, v));
    let mut update = request.send().await;
    let ok = update.expect(200).await;
    assert!(states(&ok, HeaderName::SessionExpires).is_empty());
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), None);

    uas.respond(200, "OK").await;
    let ok = call.expect(200).await;
    assert_eq!(states(&ok, HeaderName::SessionExpires), ["600;refresher=uac"]);
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Peer)));
    s.hangup(&mut alice).await;
    let _report = s.finish().await;
}

/// The port of the media server the announcement service dials.
const MRF_PORT: u16 = 5674;

/// A stack whose route defers its dial to an announcement service, `caller`'s
/// side stated so beside bob's.
async fn deferring(name: &str, caller: Option<SessionTimer>) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob| {
        routed(bob, (caller, every(600)), |route| {
            let plan = serde_json::json!({
                "clip_id": "intro-001",
                "mrf_host": "127.0.0.1",
                "mrf_port": MRF_PORT,
                "dest_host": "127.0.0.1",
                "dest_port": route.destination.port(),
                "defer_routing": true,
            });
            route.service_ext.insert("announcement".into(), plan);
        })
        .services(vec![announcement::service()])
    })
    .await
}

/// Before a service dials anyone, the side's own statement decides whether the
/// timer alice requires is served; the media leg is offered none.
#[tokio::test(start_paused = true)]
async fn a_deferred_route_serves_a_required_timer_on_a_stated_side_alone() {
    let s = deferring("own-timer-deferred-stated", every(600)).await;
    let mrf = s.h.agent("mrf", &format!("127.0.0.1:{MRF_PORT}")).await;
    let mut call = invite(&s, SHE_REQUIRES).send().await;
    let mut to_mrf = mrf.receive("INVITE").await;
    assert!(!offers(to_mrf.request()));
    assert!(asks(to_mrf.request(), HeaderName::SessionExpires).is_empty());
    assert!(asks(to_mrf.request(), HeaderName::Require).is_empty());
    to_mrf.respond(503, "Service Unavailable").await;
    mrf.receive("ACK").await;
    call.expect(503).await;
    let _report = s.finish().await;

    let s = deferring("own-timer-deferred-unstated", None).await;
    let mrf = s.h.agent("mrf", &format!("127.0.0.1:{MRF_PORT}")).await;
    let mut call = invite(&s, SHE_REQUIRES).send().await;
    s.h.advance(RELAY_WINDOW).await;
    let dialled = (mrf.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(dialled, (None, None)), "nobody is dialled: {dialled:?}");
    let refusal = call.expect(420).await;
    assert_eq!(states(&refusal, HeaderName::Unsupported), ["timer"]);
    let _report = s.finish().await;
}
