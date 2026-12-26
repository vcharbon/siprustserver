//! A release reroute whose replacement INVITE carries no offer (RFC 3264 §4).
//!
//! A INVITEs B with no session description, B offers in its 2xx and A
//! answers in her ACK, so the INVITE the stack holds of hers offers nothing.
//! When the call's maximum duration fires and the release consult routes the
//! call to C, the replacement INVITE offers nothing either: C offers in its
//! 2xx, and the ACK of that 2xx MUST carry the answer (RFC 3261 §13.2.2.4).
//! The answer is A's: the a-realign re-INVITE carries C's offer to her, and
//! the ACK to C waits for her 2xx and carries her answer (RFC 3725 §4.1, flow
//! I). An offer of A's INVITE changes nothing: the replacement INVITE makes
//! none of hers (ADR-0074). While it waits, C's re-sent 2xx draws no ACK. When
//! her answer never comes (she refuses, or never answers), the ACK answers C's
//! offer rejecting every stream (RFC 3264 §6) ahead of the teardown's BYE,
//! inside C's 64·T1 window on its 2xx (§13.3.1.4). The same holds where A's
//! INVITE carries a body that is no session description, which rides to C. The
//! replacement INVITE, offering nothing, solicits no reliable provisional: an
//! offer in one would be owed its answer in a PRACK (RFC 3262 §5) before A
//! could give it. Where the route substitutes an offer, C's 2xx answers it:
//! the ACK to C leaves at once and the reroute guard keeps its configured
//! span.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::{CdrEventType, ReleaseEventKind};

use crate::common::sdp::{apart_from_origin, rejects_every_stream};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::header::HeaderName;
use sip_net_testkit::RecordedSipEntry;

/// B's offer in the 2xx to A's INVITE.
const BOB_OFFER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to [`BOB_OFFER`], in her ACK.
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's offer in her INVITE, where she makes one.
const ALICE_OFFER: &str = ALICE_ANSWER;
/// B's answer to [`ALICE_OFFER`].
const BOB_ANSWER: &str = BOB_OFFER;
/// C's offer in the 2xx to the offerless replacement INVITE.
const CAROL_OFFER: &str = "v=0\r\no=carol 7 7 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The offer the release route substitutes, where it states one.
const ROUTE_OFFER: &str = "v=0\r\no=route 5 5 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's answer to [`ROUTE_OFFER`].
const CAROL_ANSWER: &str = CAROL_OFFER;
/// A's answer to [`CAROL_OFFER`] in her 2xx to the a-realign re-INVITE, her
/// session one version up.
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A body of A's INVITE that is no session description.
const NON_SDP_BODY: &str = "<?xml version=\"1.0\"?><note>no session here</note>";

/// The maximum call duration of the A↔B route.
const CAP: Duration = Duration::from_secs(60);
/// Past [`CAP`]: the release consult and the replacement INVITE are out,
/// inside that INVITE's first retransmission interval.
const PAST_THE_CAP: Duration = Duration::from_millis(60_020);
/// RFC 3261's T1, the first rung of C's 2xx ladder (§13.3.1.4).
const T1: Duration = Duration::from_millis(500);
/// The longest the ACK of C's offering 2xx waits for A's answer: 60·T1, four
/// T1 inside C's 64·T1 (32 s) give-up on its unacknowledged 2xx (RFC 3261
/// §13.3.1.4), whatever the reroute guard is configured to.
const HOLD_BOUND: Duration = Duration::from_secs(30);
/// C's give-up on its unacknowledged 2xx: 64·T1 (RFC 3261 §13.3.1.4).
const TARGET_GIVE_UP: Duration = Duration::from_secs(32);

/// What A's INVITE carries, and whether the release route makes an offer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CallerInvite {
    /// No body: B offers in its 2xx, A answers in her ACK.
    Offerless,
    /// A body that is no session description: B offers, A answers in her ACK.
    NonSdpBody,
    /// An offer B answers in his 2xx.
    Offering,
    /// An offer B answers in his 2xx, the release route stating
    /// [`ROUTE_OFFER`].
    OfferingThenRouted,
}

/// The parties once C has answered the replacement INVITE and A holds the
/// a-realign re-INVITE, unanswered.
struct Realigning {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    replacement: ServerTxn,
    a_realign: ServerTxn,
}

impl Realigning {
    /// Every ACK the stack sent C.
    fn acks_to_carol(&self) -> Vec<(usize, RecordedSipEntry)> {
        sent(&self.h, self.b2bua.addr, self.carol.addr(), "ACK ")
    }

    /// Every 2xx C sent the stack, first and copies.
    fn carols_2xx(&self) -> Vec<(usize, RecordedSipEntry)> {
        sent(&self.h, self.carol.addr(), self.b2bua.addr, "SIP/2.0 200")
    }

    /// Where on the wire A's first 2xx to the a-realign re-INVITE left.
    fn alice_answer_at(&self) -> usize {
        let answers = sent(&self.h, self.alice.addr(), self.b2bua.addr, "SIP/2.0 200");
        answers.last().expect("A answered the a-realign re-INVITE").0
    }

    /// The wire's length now: what is sent from here on lies at or past it.
    fn wire_mark(&self) -> usize {
        self.h.wire_entries().len()
    }
}

/// Every datagram `from` sent `to` whose start line begins `start`, with its
/// place on the wire.
fn sent(
    h: &Harness,
    from: SocketAddr,
    to: SocketAddr,
    start: &str,
) -> Vec<(usize, RecordedSipEntry)> {
    h.wire_entries()
        .into_iter()
        .enumerate()
        .filter(|(_, e)| e.from == from && e.to == to && e.raw.starts_with(start.as_bytes()))
        .collect()
}

/// The option tags `name` lines of `txn`'s request state.
fn option_tags(txn: &ServerTxn, name: HeaderName) -> Vec<String> {
    txn.request()
        .raw_text(name)
        .flat_map(|v| {
            v.as_str().split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>()
        })
        .collect()
}

/// The call's CDR events, as `(type, reason)` in the order written.
fn cdr_events(b2bua: &B2buaSut) -> Vec<(CdrEventType, Option<String>)> {
    b2bua
        .cdr_records()
        .iter()
        .flat_map(|r| r.events.iter().map(|e| (e.event_type, e.reason.clone())))
        .collect()
}

/// A INVITEs B stating `Supported: 100rel`, carrying what `invite` says; the
/// call is answered under a [`CAP`] whose expiry the release consult answers
/// with a route to C. The cap fires: C receives the replacement INVITE and
/// answers it 200, offering where that INVITE did not; A receives the
/// a-realign re-INVITE carrying C's description. The reroute guard is the
/// stack's default.
async fn realigning(name: &str, n: u16, invite: CallerInvite) -> Realigning {
    realigning_under(name, n, invite, None, Duration::ZERO).await
}

/// [`realigning`] under a reroute guard of `guard` where one is given, C
/// ringing `carol_rings` before its 200.
async fn realigning_under(
    name: &str,
    n: u16,
    invite: CallerInvite,
    guard: Option<Duration>,
    carol_rings: Duration,
) -> Realigning {
    let (alice_port, bob_port, b2bua_port, carol_port) = (6901 + n, 6921 + n, 6941 + n, 6961 + n);
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent("alice", &format!("127.0.0.1:{alice_port}")).await;
    let bob = h.agent("bob", &format!("127.0.0.1:{bob_port}")).await;
    let carol = h.agent("carol", &format!("127.0.0.1:{carol_port}")).await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to("127.0.0.1", bob_port);
                r.features.platform.max_duration_ms = CAP.as_millis() as i64;
                r.callback_context = Some("ctx-release".into());
                r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
                NewCallResponse::Route(r)
            })
            .on_release(move |_req| {
                let mut r = route_to("127.0.0.1", carol_port);
                if invite == CallerInvite::OfferingThenRouted {
                    r.update_body = BodyUpdate::Replace(ROUTE_OFFER.into());
                }
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(move |c| {
            c.keepalive_interval_sec = 3_600;
            if let Some(guard) = guard {
                c.release_reroute_guard_sec = guard.as_secs() as i64;
            }
        })
        .start(&h, "b2bua", &format!("127.0.0.1:{b2bua_port}"))
        .await;

    let to_bob = alice.invite(&bob).through(b2bua.addr).with_header("Supported", "100rel");
    let to_bob = match invite {
        CallerInvite::Offerless => to_bob,
        CallerInvite::NonSdpBody => {
            to_bob.with_body("application/xml", NON_SDP_BODY.as_bytes().to_vec())
        }
        CallerInvite::Offering | CallerInvite::OfferingThenRouted => to_bob.with_sdp(ALICE_OFFER),
    };
    let mut call = to_bob.send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    let alice_dialog = match invite {
        CallerInvite::Offering | CallerInvite::OfferingThenRouted => {
            bob_uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
            call.expect(200).await;
            call.ack().await
        }
        CallerInvite::Offerless | CallerInvite::NonSdpBody => {
            bob_uas.respond(200, "OK").with_sdp(BOB_OFFER).await;
            call.expect(200).await;
            call.ack_with(Some(ALICE_ANSWER)).await
        }
    };
    bob.receive("ACK").await;

    h.advance(PAST_THE_CAP).await;
    let mut replacement = carol.receive("INVITE").await;
    let carols_description = match invite {
        CallerInvite::OfferingThenRouted => CAROL_ANSWER,
        CallerInvite::Offerless | CallerInvite::NonSdpBody | CallerInvite::Offering => {
            assert!(replacement.request().sdp().is_none(), "the replacement INVITE makes no offer");
            CAROL_OFFER
        }
    };
    if !carol_rings.is_zero() {
        replacement.respond(180, "Ringing").await;
        h.advance(carol_rings).await;
    }
    replacement.respond(200, "OK").with_sdp(carols_description).await;

    let a_realign = alice.receive("INVITE").await;
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(a_realign.request().body())),
        apart_from_origin(carols_description),
        "the a-realign re-INVITE carries C's description"
    );
    Realigning { h, b2bua, alice, bob, carol, alice_dialog, replacement, a_realign }
}

/// A answers the a-realign re-INVITE: the ACK to C leaves after her 2xx
/// carrying her answer, the one ACK of C's 2xx.
async fn alice_answers(t: &mut Realigning) {
    t.a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN_ANSWER).await;
    t.alice.receive("ACK").await;
    let ack = t.carol.receive("ACK").await;
    let acks = t.acks_to_carol();
    assert_eq!(acks.len(), 1, "one ACK of C's 2xx");
    assert!(
        acks[0].0 > t.alice_answer_at(),
        "C's ACK waits for A's 2xx carrying the answer (RFC 3725 §4.1)"
    );
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(ack.request().body())),
        apart_from_origin(ALICE_REALIGN_ANSWER),
        "C's 2xx offered: its ACK carries A's answer (RFC 3261 §13.2.2.4)"
    );
}

/// The rerouted call goes on A↔C: B is BYE'd, A's BYE reaches C, the call
/// reaps, and its CDR records the completed reroute.
async fn completes(mut t: Realigning) {
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = t.alice_dialog.bye().await;
    t.carol.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let _ = t.h.finish().await;
    let events = cdr_events(&t.b2bua);
    assert!(
        events.iter().any(|(_, r)| r.as_deref() == Some("release-reroute-completed")),
        "the reroute completes: {events:?}"
    );
}

/// C's release once A's answer can never come: C's ACK answers its offer
/// rejecting every stream, on the wire at or past `held_until` (the wire's
/// length when the answer stopped coming) and before the teardown's BYE to
/// C, which C answers. Returns that ACK as it left.
async fn carol_released(t: &Realigning, held_until: usize) -> RecordedSipEntry {
    let ack = t.carol.receive("ACK").await;
    let body = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert!(
        rejects_every_stream(&body),
        "with A's answer never coming, C's ACK answers its offer rejecting every stream \
         (RFC 3261 §13.2.2.4, RFC 3264 §6), never bare: {body:?}"
    );
    t.carol.receive("BYE").await.respond(200, "OK").await;
    let mut acks = t.acks_to_carol();
    let bye_at = sent(&t.h, t.b2bua.addr, t.carol.addr(), "BYE ");
    assert_eq!(acks.len(), 1, "one ACK of C's 2xx");
    assert!(
        acks[0].0 >= held_until,
        "C's ACK waits for A's answer: it leaves only once that answer cannot come"
    );
    assert!(
        bye_at.first().is_some_and(|(bye, _)| acks[0].0 < *bye),
        "C's ACK leaves before the teardown's BYE"
    );
    acks.remove(0).1
}

/// The call reaps fully and the wire audit closes the run; the CDR records
/// the failed reroute as `reason`.
async fn torn_down(t: Realigning, reason: &str) {
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let _ = t.h.finish().await;
    let events = cdr_events(&t.b2bua);
    assert!(
        events.iter().any(|(_, r)| r.as_deref() == Some(reason)),
        "the reroute fails as {reason}: {events:?}"
    );
}

/// The flow-I ladder on a delayed-offer call: C's 2xx offers, A answers that
/// offer in her 2xx to the a-realign re-INVITE, and the ACK to C leaves after
/// her 2xx carrying her answer. The call goes on A↔C.
#[tokio::test(start_paused = true)]
async fn the_ack_to_the_replacements_offer_carries_the_callers_answer() {
    let mut t = realigning("release-reroute-delayed-offer", 0, CallerInvite::Offerless).await;
    alice_answers(&mut t).await;
    completes(t).await;
}

/// The same ladder where A's INVITE carries a body that is no session
/// description: the replacement INVITE carries that body whole, offering
/// nothing, and C's offer is answered by A.
#[tokio::test(start_paused = true)]
async fn a_non_sdp_body_in_the_callers_invite_is_no_offer_to_the_replacement() {
    let mut t =
        realigning("release-reroute-delayed-offer-non-sdp", 1, CallerInvite::NonSdpBody).await;
    let dialled = t.replacement.request();
    assert_eq!(String::from_utf8_lossy(dialled.body()), NON_SDP_BODY, "her body rides");
    let types: Vec<&str> = dialled.raw(HeaderName::ContentType).collect();
    assert_eq!(types, ["application/xml"], "typed as she typed it");
    alice_answers(&mut t).await;
    completes(t).await;
}

/// The replacement INVITE offers nothing, so it solicits no reliable
/// provisional, though A stated `100rel` (RFC 3262 §3, §5).
#[tokio::test(start_paused = true)]
async fn the_offerless_replacement_invite_solicits_no_reliable_provisional() {
    let mut t =
        realigning("release-reroute-delayed-offer-100rel", 2, CallerInvite::Offerless).await;
    for name in [HeaderName::Supported, HeaderName::Require] {
        let tags = option_tags(&t.replacement, name);
        assert!(
            !tags.iter().any(|t| t == "100rel"),
            "the offerless replacement INVITE states no 100rel: {tags:?}"
        );
    }
    alice_answers(&mut t).await;
    completes(t).await;
}

/// C re-sends its 2xx on its §13.3.1.4 ladder while the ACK waits for A's
/// answer: the copies draw no ACK. A's answer releases the one ACK, carrying
/// it, and a later copy draws that ACK again, byte for byte (§13.2.2.4).
#[tokio::test(start_paused = true)]
async fn the_replacements_resent_2xx_draws_no_ack_while_the_answer_is_awaited() {
    let mut t =
        realigning("release-reroute-delayed-offer-2xx-copies", 3, CallerInvite::Offerless).await;

    for rung in [T1, 2 * T1, 4 * T1] {
        t.h.advance(rung).await;
        t.replacement.respond(200, "OK").with_sdp(CAROL_OFFER).await;
    }
    t.h.advance(T1).await;
    assert_eq!(
        t.acks_to_carol().len(),
        0,
        "C's 2xx and its copies draw no ACK before A's answer: no bare or rejecting ACK leaves"
    );
    assert_eq!(t.carols_2xx().len(), 4, "C sent its 2xx and three copies on its ladder");
    t.alice.drain().await;

    alice_answers(&mut t).await;

    t.replacement.respond(200, "OK").with_sdp(CAROL_OFFER).await;
    t.carol.receive("ACK").await;
    let acks: Vec<Vec<u8>> = t.acks_to_carol().into_iter().map(|(_, e)| e.raw).collect();
    assert_eq!(acks.len(), 2, "one ACK, then one per later copy of C's 2xx");
    assert_eq!(
        String::from_utf8_lossy(&acks[1]),
        String::from_utf8_lossy(&acks[0]),
        "the copy is re-ACKed with the ACK its 2xx drew (RFC 3261 §13.2.2.4)"
    );
    completes(t).await;
}

/// A refuses the a-realign re-INVITE (488): her answer will not come, so C's
/// ACK answers its offer rejecting every stream, then the teardown BYEs A, B
/// and C.
#[tokio::test(start_paused = true)]
async fn the_callers_refusal_releases_a_rejecting_ack_before_the_teardown() {
    let mut t = realigning("release-reroute-delayed-offer-488", 4, CallerInvite::Offerless).await;

    let refused_at = t.wire_mark();
    t.a_realign.respond(488, "Not Acceptable Here").await;
    t.alice.receive("ACK").await;
    carol_released(&t, refused_at).await;
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    torn_down(t, "release-reroute-failed").await;
}

/// A never answers the a-realign re-INVITE. The default reroute guard
/// (120 s) would outlast C's 64·T1 give-up; while C's ACK waits the guard
/// fires [`HOLD_BOUND`] after C's 2xx, so C's ACK answers its offer rejecting
/// every stream inside C's window, then the teardown BYEs A, B and C.
#[tokio::test(start_paused = true)]
async fn the_guard_releases_a_rejecting_ack_inside_the_replacements_2xx_window() {
    let t = realigning("release-reroute-delayed-offer-guard", 5, CallerInvite::Offerless).await;
    held_to_the_bound(t).await;
}

/// The hold ends at [`HOLD_BOUND`] under the longest guard a configuration
/// can state too: that guard's end saturates, never wrapping behind the clock.
/// The guard itself is armed past the supported maximum, a model defect the
/// test provokes and takes.
#[tokio::test(start_paused = true)]
async fn the_longest_configurable_guard_still_releases_the_ack_at_the_hold_bound() {
    let mut t = realigning_under(
        "release-reroute-delayed-offer-longest-guard",
        8,
        CallerInvite::Offerless,
        Some(Duration::from_secs(i64::MAX as u64)),
        Duration::ZERO,
    )
    .await;
    let defects = t.b2bua.take_model_violations();
    assert_eq!(defects.len(), 1, "the guard's one arm past the maximum: {defects:?}");
    assert!(defects[0].contains("timer-armed-within-the-maximum-delay"), "{defects:?}");
    held_to_the_bound(t).await;
}

/// A never answers the a-realign re-INVITE: C's ACK waits until
/// [`HOLD_BOUND`] after its 2xx, rejects its offer's streams, and the
/// teardown BYEs A, B and C.
async fn held_to_the_bound(t: Realigning) {
    t.h.advance(HOLD_BOUND - T1).await;
    assert!(t.acks_to_carol().is_empty(), "C's ACK still waits for A's answer");
    let expired_at = t.wire_mark();
    t.h.advance(2 * T1).await;
    let ack = carol_released(&t, expired_at).await;
    let first_2xx_ms = t.carols_2xx()[0].1.sent_ms;
    let held = Duration::from_millis(ack.sent_ms - first_2xx_ms);
    assert!(
        held <= HOLD_BOUND + Duration::from_millis(1),
        "C's ACK leaves at most 60·T1 after its 2xx arrived (1 ms transit), \
         before C's {TARGET_GIVE_UP:?} give-up: {held:?}"
    );
    t.alice.receive_tolerating("BYE", &["INVITE", "CANCEL"]).await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    torn_down(t, "release-reroute-timeout").await;
}

/// A offered in her INVITE: C's ACK waits for her answer to the same bound,
/// not to the 120 s guard.
#[tokio::test(start_paused = true)]
async fn the_bound_holds_where_the_caller_offered_in_her_invite() {
    let t = realigning("release-reroute-offering-caller-guard", 9, CallerInvite::Offering).await;
    held_to_the_bound(t).await;
}

/// Where the release route states an offer, C's 2xx answers it: the ACK leaves
/// at once, bare, and the reroute guard keeps its configured span while A,
/// having sent a provisional, holds the a-realign re-INVITE past 60·T1. Her
/// answer completes the reroute.
#[tokio::test(start_paused = true)]
async fn an_offering_replacement_is_acked_at_once_under_the_whole_guard() {
    let mut t =
        realigning("release-reroute-offering-guard", 6, CallerInvite::OfferingThenRouted).await;
    assert_eq!(t.acks_to_carol().len(), 1, "C's answering 2xx is ACKed at once");
    let ack = t.carol.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "the ACK of C's answer carries no body");

    t.a_realign.respond(100, "Trying").await;
    t.h.advance(HOLD_BOUND + 2 * T1).await;
    assert!(
        sent(&t.h, t.b2bua.addr, t.carol.addr(), "BYE ").is_empty(),
        "no answer is owed C: the guard does not end the reroute at 60·T1"
    );
    t.a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN_ANSWER).await;
    t.alice.receive("ACK").await;
    completes(t).await;
}

/// A reroute guard shorter than the hold: C rings 2 s, then offers in its
/// 200, and A never answers the a-realign re-INVITE. The 20 s guard ends
/// the reroute about 18 s after C's 2xx, before [`HOLD_BOUND`]: C's ACK
/// answers its offer rejecting every stream at the guard's configured
/// instant, then the teardown BYEs A, B and C.
#[tokio::test(start_paused = true)]
async fn a_guard_ending_before_the_hold_bound_keeps_its_instant() {
    let guard = Duration::from_secs(20);
    let rings = Duration::from_secs(2);
    let t = realigning_under(
        "release-reroute-delayed-offer-short-guard",
        7,
        CallerInvite::Offerless,
        Some(guard),
        rings,
    )
    .await;

    let guard_left_at_2xx = guard - rings;
    t.h.advance(guard_left_at_2xx - T1).await;
    assert!(t.acks_to_carol().is_empty(), "C's ACK still waits for A's answer");
    let expired_at = t.wire_mark();
    t.h.advance(2 * T1).await;
    let ack = carol_released(&t, expired_at).await;
    let first_2xx_ms = t.carols_2xx()[0].1.sent_ms;
    let held = Duration::from_millis(ack.sent_ms - first_2xx_ms);
    assert!(
        held <= guard_left_at_2xx + Duration::from_millis(100),
        "the guard ends the reroute at its configured instant, not at 60·T1: {held:?}"
    );
    t.alice.receive_tolerating("BYE", &["INVITE", "CANCEL"]).await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    torn_down(t, "release-reroute-timeout").await;
}
