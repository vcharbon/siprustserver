//! An early-media promotion whose resync re-INVITE the caller A refuses for
//! now: 491 Request Pending, or 500 with a `Retry-After` (RFC 3261 §14.1,
//! §20.33; RFC 6337 §3.3). The promotion window holds and the stack sends the
//! re-INVITE again, as a new transaction, after §14.1's wait for a UAC that
//! does not own the dialog's Call-ID (0 to 2 s: A's INVITE made her dialog),
//! or after the `Retry-After`. A re-INVITE of the callee B meanwhile draws
//! 491, as during the resync. The original and three retries all refused 491
//! end the call as a refused resync does.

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

/// A's 491 holds the promotion: B's re-INVITE in the wait draws 491, and the
/// resync re-INVITE leaves again within 2 s. A's 2xx to it closes the window.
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

    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    t.assert_cdr(CdrEventType::Reject, "promote-pem-to-200:resync-failed");
    let _ = t.h.finish().await;
}
