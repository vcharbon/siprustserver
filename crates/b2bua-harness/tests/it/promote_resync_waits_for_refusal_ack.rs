//! An early-media promotion whose resync re-INVITE toward the caller A is due
//! while the stack's refusal of a re-INVITE of hers awaits her ACK (RFC 3261
//! §14.1 rule 2): her ACK to that refusal is held on the fabric, and no
//! re-INVITE reaches her before it reached the stack. The resync leaves once
//! it has. Two producers wait so: the promotion on B's 200, and the stack's
//! own retry of a resync A refused for now.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Agent, Harness};
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::{retry_after, retry_of};

/// A's offer in her INVITE and her re-INVITE, and her answer to the resync.
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's early-media answer in his 183, promoted to A's 200.
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's answer in his 200, steering media elsewhere: the resync offers it A.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// How long the fabric holds A's ACK to the stack's refusal of her re-INVITE.
const ACK_HELD: Duration = Duration::from_millis(1_500);

/// Every ACK of `alice`'s but her first, the one to the promoted 200, held
/// [`ACK_HELD`] on the fabric: her ACK to the refusal of her re-INVITE.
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

/// A B2BUA promoting B's first 183 holding a description and
/// `P-Early-Media` to A's 200.
async fn promoting(h: &Harness, addr: &str, bob_port: u16) -> B2buaSut {
    B2buaSut::route_all_to_with_18x("127.0.0.1", bob_port, RelayFirst18xStrategy::PromotePemTo200)
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(h, "b2bua", addr)
        .await
}

/// No INVITE reached `alice` `after` from now.
async fn no_invite_yet(h: &Harness, alice: &Agent, after: Duration) {
    h.advance(after).await;
    assert!(
        alice.try_receive_tolerating("INVITE", &[]).await.is_none(),
        "no re-INVITE reaches A while her ACK to the stack's refusal is in flight",
    );
}

/// A re-INVITEs in the promotion window, once she ACKed the promoted 200: the
/// stack refuses it 491, and her ACK to that 491 is in flight when B's 200
/// steering media elsewhere arrives. The resync leaves on her ACK.
#[tokio::test(start_paused = true)]
async fn the_resync_waits_for_her_ack_of_a_refusal_in_the_window() {
    const ALICE: &str = "127.0.0.1:6880";
    let h = Harness::with_transit_delay_and_send_delay(
        "promote-resync-waits-for-refusal-ack",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6881").await;
    let b2bua = promoting(&h, "127.0.0.1:6882", 6881).await;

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
    no_invite_yet(&h, &alice, Duration::from_millis(500)).await;

    let mut resync = alice.receive("INVITE").await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "the resync re-INVITE offers B's final description",
    );
    resync.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// A refuses the resync 500 with `Retry-After: 1`, then re-INVITEs in the
/// wait: the stack refuses it 491, and her ACK to that 491 is in flight when
/// the retry is due. The retry leaves on her ACK.
#[tokio::test(start_paused = true)]
async fn the_resync_retry_waits_for_her_ack_of_a_refusal_in_the_wait() {
    const ALICE: &str = "127.0.0.1:6883";
    let h = Harness::with_transit_delay_and_send_delay(
        "reinvite-retry-waits-for-refusal-ack",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6884").await;
    let b2bua = promoting(&h, "127.0.0.1:6885", 6884).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;
    let mut resync = alice.receive("INVITE").await;
    retry_after(&mut resync, &alice, 1).await;

    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    reinvite.expect(491).await;
    no_invite_yet(&h, &alice, Duration::from_millis(1_200)).await;

    let mut retry = retry_of(&resync, &alice).await;
    retry.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
