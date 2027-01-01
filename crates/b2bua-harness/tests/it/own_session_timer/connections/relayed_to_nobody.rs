//! A party's request relayed to one that is away: on a leg the stack runs a
//! session timer on it is refused for now and the call stands (ADR-0094 §11). A
//! relayed request that drew silence, and one to a leg without a timer, end the
//! call.

use std::time::Duration;

use b2bua_harness::settle_until;
use call::features::SessionTimers;
use call::{TerminationCause, TimeoutKind};
use scenario_harness::agent::InDialogRequest;
use scenario_harness::{Dialog, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;
use sip_net_testkit::Dial;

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

/// `from`'s REFER to a third party, in the dialog.
fn refer_by(from: &mut Dialog) -> InDialogRequest<'_> {
    from.send_request(InDialogMethod::Refer).with_header("Refer-To", "<sip:5550199@192.0.2.9>")
}

/// `from`'s NOTIFY of the REFER it took, in `state`, carrying `frag`.
fn notify<'a>(from: &'a mut Dialog, (state, frag): (&str, &str)) -> InDialogRequest<'a> {
    let notify = from.send_request(InDialogMethod::Notify).with_header("Event", "refer");
    let notify = notify.with_header("Subscription-State", state);
    notify.with_body("message/sipfrag;version=2.0", frag.as_bytes().to_vec())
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

/// bob is away while alice reports on the REFER he sent and refers him in turn:
/// each is answered 500 with a `Retry-After`, where silence would leave her to her
/// Timer F, and the call stands.
#[tokio::test(start_paused = true)]
async fn a_request_of_a_subscription_to_a_party_that_is_away_is_refused_for_now() {
    let s = Scene::new("own-timer-tls-relay-subscription").await;
    let mut call = s.up(&[]).await;
    let mut asked = refer_by(&mut call.his).send().await;
    s.alice.receive("REFER").await.respond(202, "Accepted").await;
    asked.expect(202).await;
    let trying = ("active;expires=60", "SIP/2.0 100 Trying\r\n");
    let mut notified = notify(&mut call.hers, trying).send().await;
    s.bob.receive("NOTIFY").await.respond(200, "OK").await;
    notified.expect(200).await;
    s.until(&call, 100).await;
    s.he_vanishes();
    let done = ("terminated;reason=noresource", "SIP/2.0 200 OK\r\n");
    let mut told = vec![notify(&mut call.hers, done).send().await.expect(500).await];
    told.push(refer_by(&mut call.hers).send().await.expect(500).await);
    for refused in &told {
        assert_eq!(states(refused, HeaderName::RetryAfter), ["1"], "{refused:?}");
    }
    s.until(&call, 140).await;
    s.nobody_hears().await;
    assert_eq!(s.expires_at(&call), 568);
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// bob rings reliably for alice's re-INVITE and is gone when she acknowledges it:
/// her PRACK draws nothing, and the call stands.
#[tokio::test(start_paused = true)]
async fn a_prack_to_a_party_that_is_away_draws_nothing() {
    let s = Scene::new("own-timer-tls-relay-prack").await;
    let mut call = s.up(&[]).await;
    s.until(&call, 100).await;
    let hold = call.hers.send_request(InDialogMethod::Invite).with_sdp(&hold_at(2));
    let mut hold = hold.with_header("Supported", "100rel").send().await;
    let mut held = s.bob.receive("INVITE").await;
    held.respond(183, "Session Progress").reliable(1).await;
    let rack = {
        let ringing = hold.expect(183).await;
        let rseq = states(&ringing, HeaderName::RSeq).concat();
        format!("{rseq} {} INVITE", ringing.cseq().seq())
    };
    s.he_vanishes();
    let prack = call.hers.send_request(InDialogMethod::Prack).with_rack(&rack);
    let _unanswered = prack.send().await;
    s.h.advance(Duration::from_secs(3)).await;
    s.nobody_hears().await;
    s.he_is_back();
    held.respond(200, "OK").with_sdp(HELD).await;
    let invite_cseq = hold.expect(200).await.cseq().seq();
    call.hers.ack_for(invite_cseq, None).await;
    s.bob.receive("ACK").await;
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
