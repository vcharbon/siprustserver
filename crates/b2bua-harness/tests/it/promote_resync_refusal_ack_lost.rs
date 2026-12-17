//! An early-media promotion whose resync re-INVITE toward the caller A waits
//! for her ACK to the stack's refusal of a re-INVITE of hers (RFC 3261 §14.1
//! rule 2), and that ACK never reaches the stack within Timer H: the fabric
//! holds it [`ACK_HELD`], the shape of a takeover after the node that took it
//! was lost. Timer H ends the server transaction's wait for it (§17.2.1), so
//! the resync leaves then, and the call completes.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::retry_after;

/// A's offer in her INVITE and her re-INVITE, and her answer to the resync.
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's early-media answer in his 183, promoted to A's 200.
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's answer in his 200, steering media elsewhere: the resync offers it A.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// How long the fabric holds A's ACKs to the stack's refusal of her re-INVITE:
/// past Timer H (64·T1, 32 s).
const ACK_HELD: Duration = Duration::from_secs(40);
/// How long after the refusal A is checked for the resync: past Timer H and
/// the stack's recheck after it, before [`ACK_HELD`].
const CHECKED: Duration = Duration::from_secs(34);

/// Every ACK of `alice`'s but her first, the one to the promoted 200, held
/// [`ACK_HELD`] on the fabric: her ACKs to the refusal of her re-INVITE.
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

/// The resync re-INVITE that reached `alice` [`CHECKED`] after the refusal.
async fn resync_after_timer_h(h: &Harness, alice: &Agent) -> ServerTxn {
    h.advance(CHECKED).await;
    alice
        .try_receive_tolerating("INVITE", &[])
        .await
        .expect("the resync re-INVITE reaches A once Timer H ended the wait for her ACK")
}

/// A answers the resync `200`; her held ACKs reach the stack, past its server
/// transaction; she hangs up and the call is reaped.
async fn completes_and_hangs_up(
    h: &Harness,
    mut resync: ServerTxn,
    alice: &Agent,
    dialog: &mut Dialog,
    bob: &Agent,
    b2bua: &B2buaSut,
) {
    resync.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;
    h.advance(ACK_HELD - CHECKED).await;
    hangup(dialog, bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}

/// A re-INVITEs in the promotion window, once she ACKed the promoted 200: the
/// stack refuses it 491, and her ACKs to that 491 are held past Timer H while
/// B's 200 steering media elsewhere arrives. The resync leaves at Timer H.
#[tokio::test(start_paused = true)]
async fn the_resync_leaves_once_timer_h_ends_the_wait_for_her_ack() {
    const ALICE: &str = "127.0.0.1:6890";
    let h = Harness::with_transit_delay_and_send_delay(
        "promote-resync-refusal-ack-lost",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6891").await;
    let b2bua = promoting(&h, "127.0.0.1:6892", 6891).await;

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

    let resync = resync_after_timer_h(&h, &alice).await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "the resync re-INVITE offers B's final description",
    );
    completes_and_hangs_up(&h, resync, &alice, &mut dialog, &bob, &b2bua).await;
    let _ = h.finish().await;
}

/// A refuses the resync 500 with `Retry-After: 1`, then re-INVITEs in the
/// wait: the stack refuses it 491, and her ACKs to that 491 are held past
/// Timer H. The retry leaves at Timer H.
#[tokio::test(start_paused = true)]
async fn the_resync_retry_leaves_once_timer_h_ends_the_wait_for_her_ack() {
    const ALICE: &str = "127.0.0.1:6893";
    let h = Harness::with_transit_delay_and_send_delay(
        "reinvite-retry-refusal-ack-lost",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6894").await;
    let b2bua = promoting(&h, "127.0.0.1:6895", 6894).await;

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
    let retry = resync_after_timer_h(&h, &alice).await;
    assert_eq!(
        retry.request().cseq().seq(),
        resync.request().cseq().seq() + 1,
        "the retry leaves one CSeq up",
    );
    completes_and_hangs_up(&h, retry, &alice, &mut dialog, &bob, &b2bua).await;
    let _ = h.finish().await;
}
