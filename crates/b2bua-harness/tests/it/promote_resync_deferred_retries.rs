//! An early-media promotion whose resync re-INVITE toward the caller A is due
//! while the stack's refusal of a re-INVITE of hers awaits her ACK (RFC 3261
//! §14.1 rule 2): the resync waits unsent until that ACK, then leaves with
//! every retry a resync holds (ADR-0075). A refuses it and each retry 491; the
//! refusal of the third retry is its answer, and the call ends as on a refused
//! resync.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::{request_pending, retry_of, RETRIES};

/// A's offer in her INVITE and her re-INVITE.
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's early-media answer in his 183, promoted to A's 200.
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's answer in his 200, steering media elsewhere: the resync offers it A.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// How long the fabric holds A's ACK to the stack's refusal of her re-INVITE.
const ACK_HELD: Duration = Duration::from_millis(1_500);

/// How long after B's 200 A is checked for the resync: before [`ACK_HELD`].
const CHECKED: Duration = Duration::from_millis(500);

/// Every ACK of `alice`'s but her first, the one to the promoted 200, held
/// [`ACK_HELD`] on the fabric: her ACK to the stack's 491 of her re-INVITE,
/// and its repeats. She sends no other: her refusals are the stack's to ACK.
fn her_refusal_acks_held(alice: &str) -> sip_net_testkit::SendDelay {
    let alice: SocketAddr = alice.parse().expect("an address");
    let first = AtomicU32::new(0);
    Arc::new(move |src, _dst, datagram| {
        if src != alice || !datagram.starts_with(b"ACK ") {
            return None;
        }
        let cseq = sip_message::sniff::cseq_number(datagram)?;
        let first = match first.compare_exchange(0, cseq, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => cseq,
            Err(seen) => seen,
        };
        (cseq != first).then_some(ACK_HELD)
    })
}

/// A re-INVITEs in the promotion window: the stack refuses it 491, and B's
/// 200 steering media elsewhere arrives while her ACK to that 491 is in
/// flight. The resync leaves once that ACK arrived; A refuses it and three
/// retries 491, and the call ends.
#[tokio::test(start_paused = true)]
async fn a_resync_that_waited_for_her_ack_keeps_its_three_retries() {
    const ALICE: &str = "127.0.0.1:6896";
    let h = Harness::with_transit_delay_and_send_delay(
        "promote-resync-deferred-retries",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6897").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 6897, RelayFirst18xStrategy::PromotePemTo200)
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", "127.0.0.1:6898")
            .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    reinvite.expect(491).await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;
    h.advance(CHECKED).await;
    assert!(
        alice.try_receive_tolerating("INVITE", &[]).await.is_none(),
        "no re-INVITE reaches A while her ACK to the stack's refusal is in flight",
    );

    let mut resync = alice.receive("INVITE").await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "the resync re-INVITE offers B's final description",
    );
    for _ in 0..RETRIES {
        request_pending(&mut resync, &alice).await;
        resync = retry_of(&resync, &alice).await;
    }
    request_pending(&mut resync, &alice).await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
