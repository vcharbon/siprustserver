//! A party that refreshes its session with an offer while the other is away
//! (ADR-0094 §6, §11). An offer that changes nothing is answered here with the
//! description its sender holds, and refreshes its sender's session alone: the
//! party that is away is the one whose expiry ends the call.

use std::time::Duration;

use call::features::SessionTimers;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Dialog;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;
use sip_net_testkit::Dial;

use super::super::timed::{every, reinvite, states, SHE_REFRESHES};
use super::{at, Scene, Up, BOB, HE_REFRESHES, HOME, TLS_HOME};

/// alice's address over TLS, of another name than bob's.
const HERS: &str = "192.0.2.7:5060";

/// Each side at 600 seconds.
fn both() -> SessionTimers {
    SessionTimers { caller: every(600), callee: every(600) }
}

/// `from`'s `method`, offering `sdp` and asking the refresher's role, and the
/// final `status` it draws.
async fn refreshes(
    from: &mut Dialog,
    (method, sdp): (InDialogMethod, Option<&str>),
    status: u16,
) -> SipResponse {
    let request = from.send_request(method);
    let request = match sdp {
        Some(sdp) => request.with_sdp(sdp),
        None => request,
    };
    let request = SHE_REFRESHES.iter().fold(request, |r, (n, v)| r.with_header(n, v));
    request.send().await.expect(status).await
}

/// [`refreshes`], taken here with `held`; a re-INVITE's 2xx is acknowledged.
async fn is_refreshed_here(from: &mut Dialog, (method, sdp): (InDialogMethod, &str), held: &str) {
    let taken = refreshes(from, (method, Some(sdp)), 200).await;
    assert_eq!(taken.sdp(), Some(held.as_bytes()), "{method:?}");
    assert_eq!(states(&taken, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(states(&taken, HeaderName::Contact).len(), 1);
    if method == InDialogMethod::Invite {
        from.ack(None).await;
    }
}

/// Each party refreshing its own session: alice from the INVITE on.
async fn each_refreshes(name: &str) -> (Scene, Up) {
    let s = Scene::stating(name, both()).await;
    let call = s.up_through(HOME, SHE_REFRESHES, HE_REFRESHES).await;
    (s, call)
}

/// bob, whom the stack refreshes, is away from 295 seconds to 308. Her refresh at
/// 300 is the only one she sends, and the call goes on past 568, where her first
/// session ended.
#[tokio::test(start_paused = true)]
async fn her_refresh_while_he_is_away_keeps_the_call_he_comes_back_to() {
    let s = Scene::stating("own-timer-tls-her-refresh", both()).await;
    let mut call = s.up_through(HOME, SHE_REFRESHES, &[]).await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.until(&call, 300).await;
    is_refreshed_here(&mut call.hers, (InDialogMethod::Invite, OFFER_SDP), ANSWER_SDP).await;
    assert_eq!(s.leg_expires_at(&call, "a"), 300 + 568);
    assert_eq!(s.leg_expires_at(&call, "b-1"), 568);
    s.until(&call, 308).await;
    s.nobody_hears().await;
    s.he_is_back();
    s.until(&call, 311).await;
    s.he_is_refreshed().await;
    s.until(&call, 600).await;
    s.nobody_hears().await;
    s.she_hangs_up(call).await;
}

/// bob is away from 295 seconds to 400. Her refreshes meanwhile are taken here,
/// and her next one crosses to him and refreshes both.
#[tokio::test(start_paused = true)]
async fn her_refresh_crosses_again_once_he_is_back() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-crosses").await;
    s.until(&call, 295).await;
    s.he_vanishes();
    for seconds in [300, 380] {
        s.until(&call, seconds).await;
        is_refreshed_here(&mut call.hers, (InDialogMethod::Invite, OFFER_SDP), ANSWER_SDP).await;
    }
    s.until(&call, 400).await;
    s.nobody_hears().await;
    s.he_is_back();
    s.until(&call, 420).await;
    reinvite(&mut call.hers, &s.bob, SHE_REFRESHES, HE_REFRESHES).await;
    for leg in ["a", "b-1"] {
        assert_eq!(s.leg_expires_at(&call, leg), 420 + 568, "{leg}");
    }
    s.until(&call, 600).await;
    s.nobody_hears().await;
    s.she_hangs_up(call).await;
}

/// bob refreshed his session at 290 seconds and never comes back. Her refreshes,
/// by UPDATE or re-INVITE, keep hers and put his off by nothing: the call ends at
/// his expiry.
#[tokio::test(start_paused = true)]
async fn a_party_that_stays_away_is_the_one_whose_expiry_ends_the_call() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-alone").await;
    s.until(&call, 290).await;
    refreshes(&mut call.his, (InDialogMethod::Update, None), 200).await;
    s.until(&call, 295).await;
    s.he_vanishes();
    for (seconds, method) in [
        (300, InDialogMethod::Invite),
        (500, InDialogMethod::Update),
        (700, InDialogMethod::Invite),
        (850, InDialogMethod::Update),
    ] {
        s.until(&call, seconds).await;
        is_refreshed_here(&mut call.hers, (method, OFFER_SDP), ANSWER_SDP).await;
        assert_eq!(s.leg_expires_at(&call, "b-1"), 290 + 568, "{seconds}");
    }
    s.until(&call, 857).await;
    s.nobody_hears().await;
    s.ends_without_him().await;
}

/// alice, over TLS too, is the one away: bob's refresh by re-INVITE is answered
/// with the offer of hers he holds, and her expiry ends the call.
#[tokio::test(start_paused = true)]
async fn his_refresh_is_taken_while_she_is_away() {
    let known = [TLS_HOME, HERS, BOB];
    let s = Scene::connecting("own-timer-tls-his-refresh", both(), HERS, &known).await;
    let mut call = s.up_through(TLS_HOME, SHE_REFRESHES, HE_REFRESHES).await;
    s.until(&call, 290).await;
    assert!(s.net.streams().reset(at(TLS_HOME), at(HERS)) > 0, "she had a connection");
    s.net.streams().set_dial(at(HERS), Dial::Refused);
    s.until(&call, 300).await;
    is_refreshed_here(&mut call.his, (InDialogMethod::Invite, ANSWER_SDP), OFFER_SDP).await;
    assert_eq!(s.leg_expires_at(&call, "b-1"), 300 + 568);
    s.until(&call, 567).await;
    s.nobody_hears().await;
    s.until(&call, 569).await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert!(s.alice.take_queued().await.is_none(), "nothing reaches her");
    s.finish().await;
}

/// bob held the call, then offered what alice refused. Her refresh under his hold
/// is answered with the hold, which she holds, under the version after the one
/// she refused (RFC 3264 §8); one that would receive him again is for him.
#[tokio::test(start_paused = true)]
async fn a_refresh_is_answered_with_the_session_she_holds_by_then() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-held").await;
    let sdp = |of: &str, by: &str, version: u32, direction: &str| {
        of.replace(&format!("{by} 1 1"), &format!("{by} 1 {version}")) + direction
    };
    let his = |version, direction: &str| sdp(ANSWER_SDP, "bob", version, direction);
    let hers = |version, direction: &str| sdp(OFFER_SDP, "alice", version, direction);
    let mut hold = call.his.request(InDialogMethod::Invite, Some(&his(2, "a=sendonly\r\n"))).await;
    let mut held = s.alice.receive("INVITE").await;
    held.respond(200, "OK").with_sdp(&hers(2, "a=recvonly\r\n")).await;
    hold.expect(200).await;
    call.his.ack(None).await;
    s.alice.receive("ACK").await;
    let mut moved = call.his.request(InDialogMethod::Invite, Some(&his(3, "a=inactive\r\n"))).await;
    s.alice.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    moved.expect(488).await;
    s.alice.receive("ACK").await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.until(&call, 300).await;
    let refresh = hers(2, "a=recvonly\r\n");
    let refresh = (InDialogMethod::Update, refresh.as_str());
    is_refreshed_here(&mut call.hers, refresh, &his(4, "a=sendonly\r\n")).await;
    s.until(&call, 340).await;
    let resumed = hers(3, "a=sendrecv\r\n");
    refreshes(&mut call.hers, (InDialogMethod::Update, Some(&resumed)), 500).await;
    assert_eq!(s.leg_expires_at(&call, "a"), 300 + 568);
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// The offer she repeats receives alone, and the description she holds, bob's offer
/// that she so answered, would receive too: no answer to hers (RFC 3264 §6.1), so
/// the refresh is refused for now.
#[tokio::test(start_paused = true)]
async fn a_held_description_her_offer_does_not_admit_is_no_answer() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-unfit").await;
    let again = ANSWER_SDP.replace("bob 1 1", "bob 1 2") + "a=sendrecv\r\n";
    let receives = OFFER_SDP.replace("alice 1 1", "alice 1 2") + "a=recvonly\r\n";
    let mut asked = call.his.request(InDialogMethod::Update, Some(&again)).await;
    s.alice.receive("UPDATE").await.respond(200, "OK").with_sdp(&receives).await;
    asked.expect(200).await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.until(&call, 300).await;
    refreshes(&mut call.hers, (InDialogMethod::Update, Some(&receives)), 500).await;
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// Her side runs no timer: her unchanged offer refreshes nothing of hers, and bob is
/// the only one to answer it.
#[tokio::test(start_paused = true)]
async fn a_party_without_a_timer_is_answered_nothing_here() {
    let s = Scene::new("own-timer-tls-her-refresh-untimed").await;
    let mut call = s.up(HE_REFRESHES).await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.until(&call, 300).await;
    refreshes(&mut call.hers, (InDialogMethod::Invite, Some(OFFER_SDP)), 500).await;
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// She cancels her refresh while the stack still dials bob: it ends with 487 (RFC
/// 3261 §9.2) and refreshes nothing.
#[tokio::test(start_paused = true)]
async fn a_refresh_she_cancelled_is_not_taken() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-cancelled").await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.net.streams().set_dial(at(BOB), Dial::Unanswered);
    s.until(&call, 300).await;
    let mut refresh = call.hers.reinvite(Some(OFFER_SDP)).await;
    s.h.advance(Duration::from_millis(100)).await;
    refresh.cancel().await.expect(200).await;
    s.h.advance(Duration::from_secs(2)).await;
    refresh.expect(487).await;
    assert_eq!(s.leg_expires_at(&call, "a"), 568);
    s.he_is_back();
    s.she_hangs_up(call).await;
}

/// Her ACK is late: the 2xx given here is repeated until it comes (RFC 3261
/// §13.3.1.4), and it goes no further, bob there again or not.
#[tokio::test(start_paused = true)]
async fn the_2xx_of_a_refresh_taken_here_is_repeated_until_her_ack() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-refresh-unacked").await;
    s.until(&call, 295).await;
    s.he_vanishes();
    s.until(&call, 300).await;
    let offer = call.hers.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP);
    let mut offer = offer.send().await;
    for _ in 0..2 {
        assert_eq!(offer.expect(200).await.sdp(), Some(ANSWER_SDP.as_bytes()));
    }
    s.he_is_back();
    call.hers.ack(None).await;
    s.h.advance(Duration::from_secs(3)).await;
    s.nobody_hears().await;
    s.she_hangs_up(call).await;
}

/// What a refresh asks of bob while he is away is refused for now and leaves her
/// session to its expiry: a hold, a codec, and a re-INVITE that leaves him the offer. The
/// session she had, under a later version, is then taken.
#[tokio::test(start_paused = true)]
async fn a_refresh_that_asks_something_of_him_is_refused_for_now() {
    let (s, mut call) = each_refreshes("own-timer-tls-her-hold").await;
    s.until(&call, 295).await;
    s.he_vanishes();
    let offer = |version: u32| OFFER_SDP.replace("alice 1 1", &format!("alice 1 {version}"));
    let held = offer(2) + "a=sendonly\r\n";
    let recoded = offer(3).replace("RTP/AVP 0", "RTP/AVP 8");
    for (seconds, asked) in [
        (300, (InDialogMethod::Invite, Some(held.as_str()))),
        (340, (InDialogMethod::Update, Some(held.as_str()))),
        (380, (InDialogMethod::Invite, Some(recoded.as_str()))),
        (420, (InDialogMethod::Invite, None)),
    ] {
        s.until(&call, seconds).await;
        let refused = refreshes(&mut call.hers, asked, 500).await;
        assert_eq!(states(&refused, HeaderName::RetryAfter), ["1"], "{asked:?}");
        assert_eq!(s.leg_expires_at(&call, "a"), 568, "{asked:?}");
    }
    s.until(&call, 460).await;
    is_refreshed_here(&mut call.hers, (InDialogMethod::Invite, &offer(4)), ANSWER_SDP).await;
    assert_eq!(s.leg_expires_at(&call, "a"), 460 + 568);
    s.until(&call, 500).await;
    s.nobody_hears().await;
    s.he_is_back();
    s.she_hangs_up(call).await;
}
