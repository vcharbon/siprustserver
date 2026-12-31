//! An established call's reroute whose a-realign re-INVITE the caller A
//! refuses for now: 491 Request Pending, or 500 with a `Retry-After` (RFC
//! 3261 §14.1, §20.33; RFC 6337 §3.3). The reroute holds its phase and the
//! stack sends the re-INVITE again, as a new transaction, after §14.1's wait
//! for a UAC that does not own the dialog's Call-ID (0 to 2 s: A's INVITE made
//! her dialog), or after the `Retry-After`. A re-INVITE of the replacement
//! leg meanwhile draws 491 from the reroute's own glare rule, as during the
//! phase; an UPDATE offer of either party draws 491 since the waiting
//! re-INVITE's offer is the stack's (RFC 3311 §5.2). The original and three
//! retries all refused 491 take the reroute's failure teardown. The waits
//! spend the bound on the ACK of the replacement leg's offering 2xx: past it
//! the reroute ends whatever retries are left.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::{CdrEventType, ReleaseEventKind};

use crate::common::reinvite_retry::{
    request_pending, retry_after, retry_of, waited_ms, NON_OWNER_WAIT_MS, RETRIES,
};
use crate::common::sdp::apart_from_origin;
use crate::common::transfer::{target_released, transferee_answers};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::RecordedSipEntry;

/// A's offer in her INVITE.
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// B's answer to [`OFFER`].
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// The replacement leg's description in its 2xx, what the a-realign
/// re-INVITE offers A: its offer, or its answer to [`SUBSTITUTE`].
const CAROL_SESSION: &str = "v=0\r\no=carol 7 7 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
/// The replacement leg's offer in its own re-INVITE in the wait, its session
/// one version up.
const CAROL_SECOND: &str = "v=0\r\no=carol 7 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";
/// The offer a release route substitutes for the replacement leg.
const SUBSTITUTE: &str = "v=0\r\no=route 5 5 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";
/// A's answer to the a-realign re-INVITE, her session one version up.
const ALICE_REALIGN: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The maximum duration of the A↔B route, whose expiry raises the release
/// consult.
const CAP: Duration = Duration::from_secs(60);

/// The longest the ACK of C's offering 2xx waits for A's answer: 60·T1, inside
/// C's 64·T1 give-up on that 2xx (RFC 3261 §13.3.1.4).
const HOLD_BOUND: Duration = Duration::from_secs(30);

/// Who makes the offer of the exchange with the replacement leg C.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offerer {
    /// C, in its 2xx: its ACK waits for A's answer, and until then C may
    /// offer nothing more (RFC 3264 §4) nor re-INVITE (RFC 3261 §14.1).
    Replacement,
    /// The release route, [`SUBSTITUTE`]: C's 2xx answers it and is ACKed at
    /// once.
    Route,
}

/// The parties once the replacement leg C answered and A holds the a-realign
/// re-INVITE carrying C's description.
struct ARealigning {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    carol_dialog: Dialog,
    a_realign: ServerTxn,
    offerer: Offerer,
}

/// A calls B on a route capped at [`CAP`] and subscribed to its expiry; the
/// release consult answers with a route to C, `offerer` making the offer of
/// their exchange; C answers and A receives the a-realign re-INVITE.
async fn a_realigning(name: &str, offerer: Offerer) -> ARealigning {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent("alice", "127.0.0.1:5062").await;
    let bob = h.agent("bob", "127.0.0.1:5072").await;
    let carol = h.agent("carol", "127.0.0.1:5092").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_req| {
                let mut r = route_to("127.0.0.1", 5072);
                r.features.platform.max_duration_ms = i64::try_from(CAP.as_millis()).unwrap();
                r.callback_context = Some("ctx-release".into());
                r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
                NewCallResponse::Route(r)
            })
            .on_release(move |_req| {
                let mut r = route_to("127.0.0.1", 5092);
                if offerer == Offerer::Route {
                    r.update_body = BodyUpdate::Replace(SUBSTITUTE.into());
                }
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", "127.0.0.1:5082")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(CAP + Duration::from_secs(1)).await;
    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(200, "OK").with_sdp(CAROL_SESSION).await;
    if offerer == Offerer::Route {
        carol.receive("ACK").await;
    }
    let a_realign = alice.receive("INVITE").await;
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(a_realign.request().body())),
        apart_from_origin(CAROL_SESSION),
        "the a-realign re-INVITE offers the replacement leg's description"
    );
    let carol_dialog = carol_uas.dialog();
    ARealigning { h, b2bua, alice, bob, carol, alice_dialog, carol_dialog, a_realign, offerer }
}

/// The instant `read` gives of the first datagram `from` sent whose start line
/// begins `start`.
fn first_ms(
    h: &Harness,
    from: SocketAddr,
    start: &str,
    read: fn(&RecordedSipEntry) -> Option<u64>,
) -> u64 {
    let wire = h.wire_entries();
    let first = wire.iter().find(|e| e.from == from && e.raw.starts_with(start.as_bytes()));
    first.and_then(read).expect("one crossed the wire")
}

impl ARealigning {
    /// The wait before the stack's last re-INVITE to A.
    fn waited(&self) -> u64 {
        waited_ms(&self.h, self.b2bua.addr, self.alice.addr())
    }

    /// The call's CDR holds an event of `event_type` stating `reason`.
    fn assert_cdr(&self, event_type: CdrEventType, reason: &str) {
        let records = self.b2bua.cdr_records();
        let events: Vec<(CdrEventType, Option<String>)> = records
            .iter()
            .flat_map(|r| r.events.iter().map(|e| (e.event_type, e.reason.clone())))
            .collect();
        assert!(
            events.iter().any(|(e, r)| *e == event_type && r.as_deref() == Some(reason)),
            "the CDR states {event_type:?} {reason}: {events:?}"
        );
    }
}

/// A answers `retry`: the reroute completes (B BYE'd), A's BYE ends the call,
/// which reaps.
async fn completes(mut t: ARealigning, mut retry: ServerTxn) {
    match t.offerer {
        Offerer::Replacement => {
            transferee_answers(&mut retry, &t.alice, &t.carol, ALICE_REALIGN).await;
        }
        Offerer::Route => {
            retry.respond(200, "OK").with_sdp(ALICE_REALIGN).await;
            t.alice.receive("ACK").await;
        }
    }
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = t.alice_dialog.bye().await;
    t.carol.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    t.assert_cdr(CdrEventType::Answer, "release-reroute-completed");
    let _ = t.h.finish().await;
}

/// A's 491 holds the reroute: the replacement leg's re-INVITE in the wait
/// draws 491 from `reroute-glare-reinvite`, as before the refusal, and the
/// a-realign re-INVITE leaves again within 2 s. A's 2xx to it completes the
/// reroute.
#[tokio::test(start_paused = true)]
async fn the_callers_491_is_retried_within_2_s_and_the_reroute_completes() {
    let mut t = a_realigning("reinvite-retry-reroute-491", Offerer::Route).await;
    request_pending(&mut t.a_realign, &t.alice).await;

    let mut carol_reinvite =
        t.carol_dialog.request(InDialogMethod::Invite, Some(CAROL_SECOND)).await;
    carol_reinvite.expect(491).await;

    let retry = retry_of(&t.a_realign, &t.alice).await;
    let waited = t.waited();
    assert!(
        NON_OWNER_WAIT_MS.contains(&waited),
        "A's INVITE made her dialog, so the stack waits at most 2 s (RFC 3261 §14.1): {waited} ms"
    );
    completes(t, retry).await;
}

/// A's UPDATE offer in the wait of the a-realign re-INVITE she refused draws
/// 491 (RFC 3311 §5.2): the re-INVITE's offer is still the stack's, so no
/// answer restates her session before the retry offers it again (RFC 3264
/// §8). The retry then completes the reroute.
#[tokio::test(start_paused = true)]
async fn the_callers_update_offer_in_the_wait_draws_491_and_the_reroute_completes() {
    let mut t = a_realigning("reinvite-retry-reroute-a-update", Offerer::Replacement).await;
    request_pending(&mut t.a_realign, &t.alice).await;

    let mut alice_update =
        t.alice_dialog.request(InDialogMethod::Update, Some(ALICE_REALIGN)).await;
    alice_update.expect(491).await;

    let retry = retry_of(&t.a_realign, &t.alice).await;
    assert!(NON_OWNER_WAIT_MS.contains(&t.waited()), "the retry waits at most 2 s");
    completes(t, retry).await;
}

/// The replacement leg's UPDATE offer in the wait draws 491: its relay would
/// ride A's dialog, where the stack's offer waits to leave again. The retry
/// then completes the reroute.
#[tokio::test(start_paused = true)]
async fn the_replacement_legs_update_offer_in_the_wait_draws_491_and_the_reroute_completes() {
    let mut t = a_realigning("reinvite-retry-reroute-c-update", Offerer::Route).await;
    request_pending(&mut t.a_realign, &t.alice).await;

    let mut carol_update = t.carol_dialog.request(InDialogMethod::Update, Some(CAROL_SECOND)).await;
    carol_update.expect(491).await;

    let retry = retry_of(&t.a_realign, &t.alice).await;
    assert!(NON_OWNER_WAIT_MS.contains(&t.waited()), "the retry waits at most 2 s");
    completes(t, retry).await;
}

/// A's 500 with `Retry-After: 1` holds the reroute: the a-realign re-INVITE
/// leaves again one second on, and A's 2xx to it completes the reroute.
#[tokio::test(start_paused = true)]
async fn the_callers_500_with_retry_after_is_retried_after_it_and_the_reroute_completes() {
    let mut t = a_realigning("reinvite-retry-reroute-500", Offerer::Replacement).await;
    retry_after(&mut t.a_realign, &t.alice, 1).await;

    let retry = retry_of(&t.a_realign, &t.alice).await;
    assert_eq!(t.waited(), 1000, "the retry leaves after the Retry-After (RFC 3261 §20.33)");
    completes(t, retry).await;
}

/// A refuses the a-realign re-INVITE and each of its three retries 491: the
/// fourth 491 is its answer, and the reroute fails as on any refusal (C's offer
/// rejected in its ACK; A, B and C BYE'd).
#[tokio::test(start_paused = true)]
async fn the_callers_491_to_the_third_retry_fails_the_reroute() {
    let mut t = a_realigning("reinvite-retry-reroute-491-x4", Offerer::Replacement).await;
    for _ in 0..RETRIES {
        request_pending(&mut t.a_realign, &t.alice).await;
        let retry = retry_of(&t.a_realign, &t.alice).await;
        t.a_realign = retry;
        assert!(NON_OWNER_WAIT_MS.contains(&t.waited()), "each retry waits at most 2 s");
    }
    request_pending(&mut t.a_realign, &t.alice).await;

    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    target_released(&t.carol).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    t.assert_cdr(CdrEventType::Reject, "release-reroute-failed");
    let _ = t.h.finish().await;
}

/// A accepts the a-realign re-INVITE: the streams its offer displaced on her
/// dialog, kept for the refusal that would bring them back (RFC 3264 §8), go
/// with her 2xx, whose answer crosses to no other leg.
#[tokio::test(start_paused = true)]
async fn the_callers_2xx_to_the_realign_keeps_nothing_of_the_streams_it_displaced() {
    let mut t = a_realigning("reinvite-reroute-displaced", Offerer::Route).await;
    let id = t.alice_dialog.call_id();
    let call_ref = call::derive_call_ref("w0", id, t.alice_dialog.local_tag());
    let displaced = |b2bua: &B2buaSut| {
        let live = b2bua.live_call(&call_ref).expect("the call is live");
        live.a_leg.sdp_session.sent_description.expect("the a-realign offer").displaced.clone()
    };
    assert!(displaced(&t.b2bua).is_some(), "the offer is open");
    t.a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN).await;
    t.alice.receive("ACK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(displaced(&t.b2bua), None, "her 2xx closed it");
    let mut alice_bye = t.alice_dialog.bye().await;
    t.carol.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let _ = t.h.finish().await;
}

/// A refuses the a-realign re-INVITE and its first two retries 500 with
/// `Retry-After: 10`: the third retry falls due past [`HOLD_BOUND`], under
/// the stack's default reroute guard. C's ACK leaves at that bound rejecting
/// its offer, the reroute ends on A, B and C, and the call writes one CDR.
#[tokio::test(start_paused = true)]
async fn the_callers_retry_afters_spend_no_more_than_the_bound_on_the_replacements_ack() {
    let mut t = a_realigning("reinvite-retry-reroute-500-x3", Offerer::Replacement).await;
    let answered = first_ms(&t.h, t.carol.addr(), "SIP/2.0 200 ", |e| e.received_ms);
    t.h.advance(Duration::from_secs(2)).await;
    for _ in 0..2 {
        retry_after(&mut t.a_realign, &t.alice, 10).await;
        t.h.advance(Duration::from_secs(10)).await;
        t.a_realign = retry_of(&t.a_realign, &t.alice).await;
    }
    retry_after(&mut t.a_realign, &t.alice, 10).await;
    t.h.advance(Duration::from_secs(8)).await;

    target_released(&t.carol).await;
    let acked = first_ms(&t.h, t.b2bua.addr, "ACK sip:carol", |e| Some(e.sent_ms));
    assert_eq!(acked - answered, HOLD_BOUND.as_millis() as u64, "how long C's ACK waited");
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert_eq!(t.b2bua.cdr_records().len(), 1, "one CDR");
    t.assert_cdr(CdrEventType::Timeout, "release-reroute-timeout");
    let _ = t.h.finish().await;
}
