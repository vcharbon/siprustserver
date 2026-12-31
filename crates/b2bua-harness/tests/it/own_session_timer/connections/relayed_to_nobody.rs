//! A party's request relayed to one that is away: on a leg the stack runs a
//! session timer on it is refused for now and the call stands (ADR-0094 §11). A
//! relayed request that drew silence, and one to a leg without a timer, end the
//! call.

use std::time::Duration;

use b2bua_harness::settle_until;
use call::features::SessionTimers;
use call::{TerminationCause, TimeoutKind};
use scenario_harness::callflow::ANSWER_SDP;
use scenario_harness::{Dialog, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;
use sip_net_testkit::Dial;

use super::super::by_reinvite::WITHOUT_UPDATE;
use super::super::timed::{every, states};
use super::{at, Scene, Up, BOB};

const HELD: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=recvonly\r\n";

/// alice's hold, her session's `version`.
fn hold_at(version: u32) -> String {
    format!(
        "v=0\r\no=alice 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio 10000 RTP/AVP 0\r\na=sendonly\r\n"
    )
}

/// The final `status` alice's `method`, describing `sdp`, draws.
async fn draws(
    hers: &mut Dialog,
    (method, sdp): (InDialogMethod, Option<&str>),
    status: u16,
) -> SipResponse {
    hers.request(method, sdp).await.expect(status).await
}

/// The call ended on the request that drew no answer: alice is hung up on.
async fn ends_on_the_request(s: Scene) {
    s.alice.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.sut.is_reaped()).await;
    let cdrs = s.sut.cdr_records();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::Timeout(TimeoutKind::Transaction))]);
    s.finish().await;
}

/// bob is away while alice sends an INFO, an UPDATE that offers and a re-INVITE
/// that adds a video: each is answered 500 with a `Retry-After` at once, and
/// nobody is hung up on. The hold she presses once he is back crosses with no
/// stream of the refused offer, and his session expires when his last 2xx says.
#[tokio::test(start_paused = true)]
async fn a_request_to_a_party_that_is_away_is_refused_for_now() {
    let s = Scene::new("own-timer-tls-relay-unreached").await;
    let mut call = s.up(&[]).await;
    s.until(&call, 100).await;
    s.he_vanishes();
    let update = hold_at(2);
    let with_video = format!("{}m=video 10004 RTP/AVP 96\r\n", hold_at(3));
    for request in [
        (InDialogMethod::Info, None),
        (InDialogMethod::Update, Some(update.as_str())),
        (InDialogMethod::Invite, Some(with_video.as_str())),
    ] {
        let refused = draws(&mut call.hers, request, 500).await;
        assert_eq!(states(&refused, HeaderName::RetryAfter), ["1"], "{request:?}");
        s.nobody_hears().await;
    }
    assert_eq!(s.expires_at(&call), 568);
    s.until(&call, 140).await;
    s.nobody_hears().await;
    s.he_is_back();
    let why = "the offers between never reached him (RFC 3261 §8.1.3.1), which the wire hides";
    for rule in ["no-new-offer-while-offer-pending", "re-offer-m-line-count-monotonic"] {
        s.h.waive(WaiverScope::rule(rule, why).on_party("b2bua/tls"));
    }

    let mut hold = call.hers.request(InDialogMethod::Invite, Some(&hold_at(4))).await;
    let mut held = s.bob.receive("INVITE").await;
    assert!(held.request().body().ends_with(b"a=sendonly\r\n"), "{:?}", held.request());
    held.respond(200, "OK").with_sdp(HELD).await;
    hold.expect(200).await;
    call.hers.ack(None).await;
    s.bob.receive("ACK").await;
    assert_eq!(s.expires_at(&call), 140 + 568);
    s.she_hangs_up(call).await;
}

/// bob takes no UPDATE, and alice's hold found him away: the refresh that
/// reaches him offers the session he still holds, not the hold.
#[tokio::test(start_paused = true)]
async fn a_hold_that_reached_nobody_is_not_what_a_refresh_offers() {
    let s = Scene::new("own-timer-tls-relay-then-refresh").await;
    let mut call = s.up(&[WITHOUT_UPDATE]).await;
    s.until(&call, 100).await;
    s.he_vanishes();
    draws(&mut call.hers, (InDialogMethod::Invite, Some(&hold_at(2))), 500).await;
    s.until(&call, 140).await;
    s.he_is_back();

    s.until(&call, 300).await;
    let mut refresh = s.bob.receive("INVITE").await;
    let offered = String::from_utf8_lossy(refresh.request().body()).into_owned();
    assert!(offered.contains("m=audio 10000 ") && !offered.contains("a=sendonly"), "{offered}");
    refresh.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    assert_eq!(s.expires_at(&call), 300 + 568);
    s.she_hangs_up(call).await;
}

/// alice cancels her hold while the stack still dials bob: her INVITE ends with
/// 487 (RFC 3261 §9.2), and the call stands.
#[tokio::test(start_paused = true)]
async fn a_hold_cancelled_while_its_party_is_dialled_is_answered_487() {
    let s = Scene::new("own-timer-tls-relay-cancelled").await;
    let mut call = s.up(&[]).await;
    s.until(&call, 100).await;
    s.he_vanishes();
    s.net.streams().set_dial(at(BOB), Dial::Unanswered);
    let mut hold = call.hers.reinvite(Some(&hold_at(2))).await;
    s.h.advance(Duration::from_millis(100)).await;
    hold.cancel().await.expect(200).await;
    s.h.advance(Duration::from_secs(2)).await;
    hold.expect(487).await;
    s.nobody_hears().await;
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// bob's connection breaks with alice's INFO on its way: nobody is told, and the
/// relay's Timer F ends the call though a session timer runs (RFC 3261
/// §12.2.1.2).
#[tokio::test(start_paused = true)]
async fn a_relayed_request_lost_with_its_connection_ends_the_call() {
    let s = Scene::new("own-timer-tls-relay-lost").await;
    let mut call = s.up(&[]).await;
    s.until(&call, 100).await;
    let _info = call.hers.request(InDialogMethod::Info, None).await;
    s.h.advance(Duration::from_millis(30)).await;
    s.he_vanishes();
    s.h.advance(Duration::from_secs(33)).await;
    ends_on_the_request(s).await;
}

/// The timer runs on alice's leg alone: her INFO to bob, who is away, ends the
/// call, which nothing else would end.
#[tokio::test(start_paused = true)]
async fn a_request_to_a_party_without_a_timer_that_is_away_ends_the_call() {
    let timers = SessionTimers { caller: every(600), callee: None };
    let s = Scene::stating("own-timer-tls-relay-untimed", timers).await;
    let mut call: Up = s.up(&[]).await;
    s.until(&call, 100).await;
    s.he_vanishes();
    let _info = call.hers.request(InDialogMethod::Info, None).await;
    ends_on_the_request(s).await;
}
