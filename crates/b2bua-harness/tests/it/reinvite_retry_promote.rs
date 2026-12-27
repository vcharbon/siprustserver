//! An early-media promotion whose resync re-INVITE the caller A refuses for
//! now: 491 Request Pending, or 500 with a `Retry-After` (RFC 3261 §14.1,
//! §20.33; RFC 6337 §3.3). The promotion window holds and the stack sends the
//! re-INVITE again, as a new transaction, after §14.1's wait for a UAC that
//! does not own the dialog's Call-ID (0 to 2 s: A's INVITE made her dialog),
//! or after a 500's `Retry-After`. A re-INVITE or an UPDATE offer of the
//! callee B meanwhile draws 491: its relay would ride A's dialog, where the
//! stack's re-INVITE waits. The original and three retries all refused 491, a
//! 500 with no `Retry-After` or one past 10 s end the call as a refused resync
//! does.

use std::time::Duration;

use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use call::CdrEventType;

use crate::common::reinvite_retry::{
    request_pending, retry_after, retry_of, waited_ms, NON_OWNER_WAIT_MS, RETRIES,
};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;

/// A's offer in her INVITE, and her answer to the resync.
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's early-media answer in his 183, promoted to A's 200.
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's answer in his 200, steering media elsewhere: the resync offers it A.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's offer in his own re-INVITE in the wait, his session one version up.
const BOB_SECOND: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The INVITE bound, in ms, as read from a send on the wire: the record is
/// written in the turn that sends.
const WHOLE_BOUND_MS: std::ops::RangeInclusive<i64> = 157_950..=158_000;

/// The parties once B's 200 confirmed the promoted call and A holds the
/// resync re-INVITE offering B's final description.
struct Resyncing {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    resync: ServerTxn,
}

/// A calls B; B's 183 holding a description and `P-Early-Media` is promoted
/// to A's 200, which A ACKs; B's 200 steers media elsewhere, so A receives
/// the resync re-INVITE.
async fn resyncing(name: &str) -> Resyncing {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent("alice", "127.0.0.1:5802").await;
    let bob = h.agent("bob", "127.0.0.1:5812").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5812, RelayFirst18xStrategy::PromotePemTo200)
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", "127.0.0.1:5822")
            .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;
    let resync = alice.receive("INVITE").await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "the resync re-INVITE offers B's final description"
    );
    let bob_dialog = uas.dialog();
    Resyncing { h, b2bua, alice, bob, alice_dialog, bob_dialog, resync }
}

impl Resyncing {
    /// The wait before the stack's last re-INVITE to A.
    fn waited(&self) -> u64 {
        waited_ms(&self.h, self.b2bua.addr, self.alice.addr())
    }

    /// From the last re-INVITE's send to A, to the end her dialog's record
    /// states for it, in ms.
    fn recorded_bound(&self) -> i64 {
        let call_ref =
            call::derive_call_ref("w0", self.alice_dialog.call_id(), self.alice_dialog.local_tag());
        let live = self.b2bua.live_call(&call_ref).expect("the call is live");
        let dialog = live.a_leg.dialogs.confirmed().expect("her dialog");
        let ends_at = dialog.sent_invite.as_ref().and_then(|r| r.deadline_ms);
        let alice = self.alice.addr();
        let wire = self.h.wire_entries();
        let sent = wire.iter().rfind(|e| e.to == alice && e.raw.starts_with(b"INVITE "));
        ends_at.expect("an end on record") - sent.expect("a re-INVITE to A").sent_ms as i64
    }

    /// The call's CDR holds an event of `event_type` whose reason starts
    /// `reason`.
    fn assert_cdr(&self, event_type: CdrEventType, reason: &str) {
        let records = self.b2bua.cdr_records();
        let events: Vec<(CdrEventType, Option<String>)> = records
            .iter()
            .flat_map(|r| r.events.iter().map(|e| (e.event_type, e.reason.clone())))
            .collect();
        assert!(
            events
                .iter()
                .any(|(e, r)| *e == event_type
                    && r.as_deref().is_some_and(|r| r.starts_with(reason))),
            "the CDR states {event_type:?} {reason}: {events:?}"
        );
    }
}

/// A answers `retry`, which closes the promotion window: her INFO reaches B,
/// her hangup ends the call, which reaps.
async fn resynced(mut t: Resyncing, mut retry: ServerTxn) {
    retry.respond(200, "OK").with_sdp(OFFER).await;
    t.alice.receive("ACK").await;
    let mut info = t.alice_dialog.request(InDialogMethod::Info, None).await;
    t.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    hangup(&mut t.alice_dialog, &t.bob).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    t.assert_cdr(CdrEventType::Answer, "promote-pem-to-200:resync-success");
    let _ = t.h.finish().await;
}

/// A's 491 holds the promotion: B's re-INVITE in the wait draws 491, its relay
/// meeting the re-INVITE that waits on A's dialog (no rule of the window's
/// answers it), and the resync re-INVITE leaves again within 2 s. A's 2xx to
/// it closes the window.
#[tokio::test(start_paused = true)]
async fn the_callers_491_is_retried_within_2_s_and_the_resync_completes() {
    let mut t = resyncing("reinvite-retry-promote-491").await;
    request_pending(&mut t.resync, &t.alice).await;

    let mut bob_reinvite = t.bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
    bob_reinvite.expect(491).await;

    let retry = retry_of(&t.resync, &t.alice).await;
    let waited = t.waited();
    assert!(
        NON_OWNER_WAIT_MS.contains(&waited),
        "A's INVITE made her dialog, so the stack waits at most 2 s (RFC 3261 §14.1): {waited} ms"
    );
    resynced(t, retry).await;
}

/// A's 500 with `Retry-After: 1` holds the promotion: the resync re-INVITE
/// leaves again one second on, and A's 2xx to it closes the window.
#[tokio::test(start_paused = true)]
async fn the_callers_500_with_retry_after_is_retried_after_it_and_the_resync_completes() {
    let mut t = resyncing("reinvite-retry-promote-500").await;
    retry_after(&mut t.resync, &t.alice, 1).await;

    let retry = retry_of(&t.resync, &t.alice).await;
    assert_eq!(t.waited(), 1000, "the retry leaves after the Retry-After (RFC 3261 §20.33)");
    resynced(t, retry).await;
}

/// B's UPDATE offer in the wait of the resync A refused draws 491 (RFC 3311
/// §5.2): its relay would ride A's dialog, where the resync's offer is still
/// the stack's, so A never answers a description the retry then offers her
/// stale (RFC 3264 §8). The retry then closes the window.
#[tokio::test(start_paused = true)]
async fn the_callees_update_offer_in_the_wait_draws_491_and_the_resync_completes() {
    let mut t = resyncing("reinvite-retry-promote-b-update").await;
    request_pending(&mut t.resync, &t.alice).await;

    let mut bob_update = t.bob_dialog.request(InDialogMethod::Update, Some(BOB_SECOND)).await;
    bob_update.expect(491).await;

    let retry = retry_of(&t.resync, &t.alice).await;
    assert!(NON_OWNER_WAIT_MS.contains(&t.waited()), "the retry waits at most 2 s");
    resynced(t, retry).await;
}

/// A's 500 with `Retry-After: 0` holds the promotion: the resync leaves
/// again after the shortest wait, 10 ms, never on the refusal's own instant.
#[tokio::test(start_paused = true)]
async fn the_callers_500_with_retry_after_0_is_retried_after_10_ms() {
    let mut t = resyncing("reinvite-retry-promote-500-ra0").await;
    retry_after(&mut t.resync, &t.alice, 0).await;

    let retry = retry_of(&t.resync, &t.alice).await;
    assert_eq!(t.waited(), 10, "the retry waits the shortest wait, 10 ms");
    resynced(t, retry).await;
}

/// A's 491 stating a `Retry-After` holds the promotion all the same: a 491's
/// wait is §14.1's, so the resync leaves again within 2 s.
#[tokio::test(start_paused = true)]
async fn the_callers_491_stating_a_retry_after_is_retried_after_the_14_1_wait() {
    let mut t = resyncing("reinvite-retry-promote-491-ra").await;
    t.resync.respond(491, "Request Pending").with_header("Retry-After", "30").await;
    t.alice.receive("ACK").await;

    let retry = retry_of(&t.resync, &t.alice).await;
    let waited = t.waited();
    assert!(NON_OWNER_WAIT_MS.contains(&waited), "the §14.1 wait, at most 2 s: {waited} ms");
    resynced(t, retry).await;
}

/// The call ends as on a refused resync: A and B BYE'd.
async fn resync_fails(t: Resyncing) {
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    t.assert_cdr(CdrEventType::Reject, "promote-pem-to-200:resync-failed");
    let _ = t.h.finish().await;
}

/// A's 500 asking a `Retry-After` of 11 s, past the longest wait, is the
/// resync's answer: no retry, and the call ends as on a refused resync.
#[tokio::test(start_paused = true)]
async fn the_callers_500_with_a_retry_after_past_10_s_ends_the_call() {
    let mut t = resyncing("reinvite-retry-promote-500-ra11").await;
    retry_after(&mut t.resync, &t.alice, 11).await;
    resync_fails(t).await;
}

/// A's 500 stating no `Retry-After` refuses the resync for good: no retry,
/// and the call ends as on a refused resync.
#[tokio::test(start_paused = true)]
async fn the_callers_500_without_retry_after_ends_the_call() {
    let mut t = resyncing("reinvite-retry-promote-500-bare").await;
    t.resync.respond(500, "Server Internal Error").await;
    t.alice.receive("ACK").await;
    resync_fails(t).await;
}

/// The record of the stack's own re-INVITE ends at the INVITE bound from its
/// send, the retry's from the retry's own.
#[tokio::test(start_paused = true)]
async fn each_send_of_the_resync_records_the_end_of_its_own_bound() {
    let mut t = resyncing("reinvite-retry-promote-bound").await;
    let first = t.recorded_bound();
    assert!(WHOLE_BOUND_MS.contains(&first), "the resync's bound: {first} ms");
    retry_after(&mut t.resync, &t.alice, 1).await;
    let retry = retry_of(&t.resync, &t.alice).await;
    let again = t.recorded_bound();
    assert!(WHOLE_BOUND_MS.contains(&again), "the retry's bound: {again} ms");
    resynced(t, retry).await;
}

/// A copy of A's 491 to the resync reaches the stack once the transaction it
/// answered is gone (RFC 3261 §17.1.1.2, Timer D), while the retry, one CSeq
/// up, rings: it refuses a send the retry replaced and is no answer. It draws
/// its ACK alone (§17.1.1.3): no retry leaves, the call is not ended, and A's
/// 2xx to the retry closes the window.
#[tokio::test(start_paused = true)]
async fn a_late_copy_of_the_491_to_the_replaced_send_is_no_answer() {
    let mut t = resyncing("reinvite-retry-promote-late-491").await;
    request_pending(&mut t.resync, &t.alice).await;
    let (alice, b2bua) = (t.alice.addr(), t.b2bua.addr);
    let refusal =
        t.h.wire_entries()
            .into_iter()
            .rfind(|e| e.from == alice && e.to == b2bua && e.raw.starts_with(b"SIP/2.0 491"))
            .expect("A's 491 on the wire");

    let mut retry = retry_of(&t.resync, &t.alice).await;
    retry.respond(180, "Ringing").await;
    t.h.advance(Duration::from_secs(33)).await;
    t.alice.try_send_datagram(&refusal.raw, b2bua).await.expect("the copy leaves");
    t.h.advance(Duration::from_millis(100)).await;
    let ack = t.alice.receive("ACK").await;
    assert_eq!(ack.request().cseq().seq(), t.resync.request().cseq().seq(), "the copy's ACK");
    assert_eq!(t.alice.drain_tu().await, 0, "no retry and no BYE reach A");
    assert_eq!(t.bob.drain_tu().await, 0, "no BYE reaches B");
    resynced(t, retry).await;
}

/// A refuses the resync re-INVITE and each of its three retries 491: the
/// fourth 491 is its answer, and the call ends as on a refused resync (A and
/// B BYE'd).
#[tokio::test(start_paused = true)]
async fn the_callers_491_to_the_third_retry_ends_the_call() {
    let mut t = resyncing("reinvite-retry-promote-491-x4").await;
    for _ in 0..RETRIES {
        request_pending(&mut t.resync, &t.alice).await;
        let retry = retry_of(&t.resync, &t.alice).await;
        t.resync = retry;
        assert!(NON_OWNER_WAIT_MS.contains(&t.waited()), "each retry waits at most 2 s");
    }
    request_pending(&mut t.resync, &t.alice).await;
    resync_fails(t).await;
}
