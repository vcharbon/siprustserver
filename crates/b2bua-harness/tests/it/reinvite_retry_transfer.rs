//! A blind transfer's realign re-INVITEs (RFC 3725 §4.1, flow I) refused for
//! now: 491 Request Pending, or 500 with a `Retry-After` (RFC 3261 §14.1,
//! §20.33; RFC 6337 §3.3). The transfer holds its phase and the stack sends
//! the re-INVITE again, as a new transaction, after §14.1's wait, or after the
//! `Retry-After`. The offerless c-realign re-INVITE toward the target C waits
//! as the owner of the dialog's Call-ID does (2.1 to 4 s: the stack dialled
//! C); the a-realign re-INVITE toward the transferee A as one that is not (0 to
//! 2 s: A's INVITE made her dialog). A re-INVITE of A meanwhile draws 491 from
//! the transfer's own realign guard, as during the phase; an UPDATE offer of
//! the refusing party in the wait draws 491 since the stack's re-INVITE is
//! still in progress on its dialog (RFC 3311 §5.2). The original and three retries all refused 491 take
//! the rollback; A's BYE in the wait ends the call with no retry sent.
//!
//! The lost-ACK flow: C's 2xx to the INVITE that dials it offers, the stack's
//! ACK carrying the answer is lost, and C refuses the c-realign re-INVITE 491
//! since its offer is unanswered (RFC 3264 §4, RFC 5407 §3.1.5). C's 2xx
//! re-sent draws the same ACK again (RFC 3261 §13.2.2.4), which closes C's
//! offer, and the retry succeeds.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;

use crate::common::reinvite_retry::{
    request_pending, retry_after, retry_of, waited_ms, NON_OWNER_WAIT_MS, OWNER_WAIT_MS, RETRIES,
};
use crate::common::sdp::apart_from_origin;
use crate::common::transfer::{target_released, transferee_answers};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate};

/// B's offer in the 2xx to A's offerless INVITE.
const BOB_OFFER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to [`BOB_OFFER`], in her ACK.
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's offer in the 2xx to the offerless INVITE that dials it.
const CHARLIE_FIRST_OFFER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's offer in its 2xx to the c-realign re-INVITE, its session one version
/// up.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's description one version up: her re-INVITE's offer in the wait, then
/// her answer to [`CHARLIE_REALIGN_OFFER`].
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// RFC 3261's T1: the first rung of C's 2xx ladder (§13.3.1.4).
const T1: Duration = Duration::from_millis(500);

/// The parties of a transfer whose c-realign re-INVITE C holds unanswered.
struct CRealigning {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    c_realign: ServerTxn,
    /// The 2xx C answered the INVITE that dialled it with.
    charlie_uas: ServerTxn,
}

/// A INVITEs B with no offer, B offers in its 2xx and A answers in her ACK. B
/// REFERs A to C; the stack dials C with no offer, C offers in its 2xx and B
/// is told the transfer succeeded; C receives the c-realign re-INVITE, with
/// no body. `h` carries the network the scenario runs on; `ack_lost`: it
/// loses the ACK of C's 2xx.
async fn c_realigning(h: Harness, ack_lost: bool) -> CRealigning {
    let alice = h.agent("alice", "127.0.0.1:5541").await;
    let bob = h.agent("bob", "127.0.0.1:5551").await;
    let charlie = h.agent("charlie", "127.0.0.1:5571").await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5551)
        .start(&h, "b2bua", "127.0.0.1:5561")
        .await;

    let mut call = alice.invite(&bob).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(BOB_OFFER).await;
    call.expect(200).await;
    let alice_dialog = call.ack_with(Some(ALICE_ANSWER)).await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let x_api_call =
        r#"{"refer_key":"refer-allow-c","destination":{"host":"127.0.0.1","port":5571}}"#;
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", "<sip:charlie@127.0.0.1:5571>")
        .with_header("X-Api-Call", x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_OFFER).await;
    if !ack_lost {
        charlie.receive("ACK").await;
    }
    let mut success = bob.receive("NOTIFY").await;
    let sipfrag = String::from_utf8_lossy(success.request().body()).into_owned();
    assert!(sipfrag.starts_with("SIP/2.0 200"), "B is told the transfer succeeded: {sipfrag:?}");
    success.respond(200, "OK").await;
    let c_realign = charlie.receive("INVITE").await;
    assert!(c_realign.request().body().is_empty(), "the c-realign re-INVITE carries no offer");
    CRealigning { h, b2bua, alice, bob, charlie, alice_dialog, c_realign, charlie_uas }
}

/// C offers in its 2xx to `c_realign`, A answers the a-realign re-INVITE that
/// carries that offer, the ACK to C carries her answer and the transfer
/// merges A with C: B is released, A's BYE ends the call, which reaps.
async fn merges(t: CRealigning, mut c_realign: ServerTxn) {
    let a_realign = a_realign(&t.alice, &mut c_realign).await;
    a_answers_and_merges(t, a_realign).await;
}

/// C offers in its 2xx to `c_realign`: `alice` receives the a-realign
/// re-INVITE carrying that offer.
async fn a_realign(alice: &Agent, c_realign: &mut ServerTxn) -> ServerTxn {
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let a_realign = alice.receive("INVITE").await;
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(a_realign.request().body())),
        apart_from_origin(CHARLIE_REALIGN_OFFER),
        "the a-realign re-INVITE carries C's offer"
    );
    a_realign
}

/// A answers `a_realign`, the ACK to C carries her answer and the transfer
/// merges A with C: B is released, A's BYE ends the call, which reaps.
async fn a_answers_and_merges(mut t: CRealigning, mut a_realign: ServerTxn) {
    transferee_answers(&mut a_realign, &t.alice, &t.charlie, ALICE_SECOND).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = t.alice_dialog.bye().await;
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert_cdr(&t.b2bua, CdrEventType::Answer, "transfer-completed");
    let _ = t.h.finish().await;
}

/// The call's CDR holds an event of `event_type` stating `reason`.
fn assert_cdr(b2bua: &B2buaSut, event_type: CdrEventType, reason: &str) {
    let events: Vec<(CdrEventType, Option<String>)> = b2bua
        .cdr_records()
        .iter()
        .flat_map(|r| r.events.iter().map(|e| (e.event_type, e.reason.clone())))
        .collect();
    assert!(
        events.iter().any(|(e, r)| *e == event_type && r.as_deref() == Some(reason)),
        "the CDR states {event_type:?} {reason}: {events:?}"
    );
}

/// The wait before the stack's last re-INVITE to C.
fn waited_for_charlie(t: &CRealigning) -> u64 {
    waited_ms(&t.h, t.b2bua.addr, t.charlie.addr())
}

/// C's 491 holds the transfer: A's re-INVITE in the wait draws 491 from
/// `transfer-a-glare-reinvite`, as before the refusal, and the c-realign
/// re-INVITE leaves again after the Call-ID owner's wait, a new
/// transaction offering nothing again. C's 2xx to it completes the transfer.
#[tokio::test(start_paused = true)]
async fn the_targets_491_is_retried_after_the_owners_wait_and_the_transfer_merges() {
    let mut t = c_realigning(Harness::with_transit_delay("reinvite-retry-c-491", 1), false).await;
    request_pending(&mut t.c_realign, &t.charlie).await;

    let mut alice_reinvite =
        t.alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
    alice_reinvite.expect(491).await;

    let retry = retry_of(&t.c_realign, &t.charlie).await;
    let waited = waited_for_charlie(&t);
    assert!(
        OWNER_WAIT_MS.contains(&waited),
        "the stack dialled C, so it waits 2.1 to 4 s (RFC 3261 §14.1): {waited} ms"
    );
    merges(t, retry).await;
}

/// C's UPDATE offer in the wait of the c-realign re-INVITE it refused draws
/// 491 (RFC 3311 §5.2): the stack's re-INVITE is still in progress on C's
/// dialog, so the offer is never relayed. The retry then completes the
/// transfer, C offering in its 2xx what its UPDATE offered.
#[tokio::test(start_paused = true)]
async fn the_targets_update_offer_in_the_wait_draws_491_and_the_retry_merges() {
    let h = Harness::with_transit_delay("reinvite-retry-c-update", 1);
    let mut t = c_realigning(h, false).await;
    request_pending(&mut t.c_realign, &t.charlie).await;

    let mut charlie_dialog = t.charlie_uas.dialog();
    let mut update =
        charlie_dialog.request(InDialogMethod::Update, Some(CHARLIE_REALIGN_OFFER)).await;
    update.expect(491).await;

    let retry = retry_of(&t.c_realign, &t.charlie).await;
    assert!(OWNER_WAIT_MS.contains(&waited_for_charlie(&t)), "the retry waits 2.1 to 4 s");
    merges(t, retry).await;
}

/// C's 500 with `Retry-After: 1` holds the transfer: the c-realign re-INVITE
/// leaves again one second on, and C's 2xx to it completes the transfer.
#[tokio::test(start_paused = true)]
async fn the_targets_500_with_retry_after_is_retried_after_it_and_the_transfer_merges() {
    let mut t = c_realigning(Harness::with_transit_delay("reinvite-retry-c-500", 1), false).await;
    retry_after(&mut t.c_realign, &t.charlie, 1).await;

    let retry = retry_of(&t.c_realign, &t.charlie).await;
    let waited = waited_for_charlie(&t);
    assert_eq!(waited, 1000, "the retry leaves after the Retry-After (RFC 3261 §20.33)");
    merges(t, retry).await;
}

/// C refuses the c-realign re-INVITE and each of its three retries 491: the
/// fourth 491 is its answer, and the transfer rolls back as on any refusal (A,
/// B and C BYE'd).
#[tokio::test(start_paused = true)]
async fn the_targets_491_to_the_third_retry_rolls_the_transfer_back() {
    let h = Harness::with_transit_delay("reinvite-retry-c-491-x4", 1);
    let mut t = c_realigning(h, false).await;
    for _ in 0..RETRIES {
        request_pending(&mut t.c_realign, &t.charlie).await;
        let retry = retry_of(&t.c_realign, &t.charlie).await;
        t.c_realign = retry;
        assert!(OWNER_WAIT_MS.contains(&waited_for_charlie(&t)), "each retry waits 2.1 to 4 s");
    }
    request_pending(&mut t.c_realign, &t.charlie).await;

    t.charlie.receive("BYE").await.respond(200, "OK").await;
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert_cdr(&t.b2bua, CdrEventType::Reject, "transfer-rollback-c-realign");
    let _ = t.h.finish().await;
}

/// A hangs up while the c-realign re-INVITE waits for its retry: the call
/// ends, B and C are BYE'd and no retry leaves.
#[tokio::test(start_paused = true)]
async fn the_transferees_bye_in_the_wait_ends_the_call_and_no_retry_leaves() {
    let mut t = c_realigning(Harness::with_transit_delay("reinvite-retry-c-a-bye", 1), false).await;
    request_pending(&mut t.c_realign, &t.charlie).await;

    let mut alice_bye = t.alice_dialog.bye().await;
    alice_bye.expect(200).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    t.h.advance(Duration::from_millis(*OWNER_WAIT_MS.end() + 100)).await;
    assert_eq!(t.charlie.drain_tu().await, 0, "no retry reaches C once the call ended");
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let _ = t.h.finish().await;
}

/// The fabric loses the first ACK `from` sends `to`; every other datagram
/// arrives.
fn lose_first_ack(from: SocketAddr, to: SocketAddr) -> SendFate {
    let lost = AtomicBool::new(false);
    Arc::new(move |src, dst, raw| {
        let ack = src == from && dst == to && sniff::req_method(raw).as_deref() == Some("ACK");
        if ack && !lost.swap(true, Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// The lost-ACK flow (module doc): C's 2xx to its dialling INVITE offers, the
/// ACK answering it is lost, and C refuses the c-realign re-INVITE 491 since
/// its offer is unanswered. C's 2xx re-sent on its ladder draws the kept ACK,
/// carrying the answer, before the retry leaves; the retry is answered and the
/// transfer merges.
#[tokio::test(start_paused = true)]
async fn the_lost_ack_answering_the_targets_offer_is_resent_and_the_retry_merges() {
    let (b2bua, charlie): (SocketAddr, SocketAddr) =
        ("127.0.0.1:5561".parse().unwrap(), "127.0.0.1:5571".parse().unwrap());
    let h = Harness::with_transit_delay_and_send_fate(
        "reinvite-retry-c-lost-ack",
        1,
        lose_first_ack(b2bua, charlie),
    );
    let mut t = c_realigning(h, true).await;
    let acks_to_charlie = |h: &Harness| -> Vec<sip_net_testkit::RecordedSipEntry> {
        let wire = h.wire_entries().into_iter();
        wire.filter(|e| e.from == b2bua && e.to == charlie && e.raw.starts_with(b"ACK ")).collect()
    };
    let first_ack = acks_to_charlie(&t.h).pop().expect("the stack ACKed C's first 2xx");
    assert!(!first_ack.delivered, "the fabric lost the ACK answering C's offer");

    request_pending(&mut t.c_realign, &t.charlie).await;
    t.h.advance(T1).await;
    t.charlie_uas.respond(200, "OK").with_sdp(CHARLIE_FIRST_OFFER).await;
    let re_ack = t.charlie.receive("ACK").await;
    assert!(!re_ack.request().body().is_empty(), "the re-sent ACK carries the answer");
    let acks: Vec<Vec<u8>> = acks_to_charlie(&t.h).into_iter().map(|e| e.raw).collect();
    assert_eq!(acks.len(), 3, "the lost ACK, the hop ACK of the 491, the re-sent ACK: {acks:?}");
    assert_eq!(
        String::from_utf8_lossy(&acks[2]),
        String::from_utf8_lossy(&first_ack.raw),
        "C's re-sent 2xx draws the ACK it drew first, byte for byte (RFC 3261 §13.2.2.4)"
    );

    let retry = retry_of(&t.c_realign, &t.charlie).await;
    assert!(OWNER_WAIT_MS.contains(&waited_for_charlie(&t)), "the retry waits 2.1 to 4 s");
    merges(t, retry).await;
}

/// The wait before the stack's last re-INVITE to A.
fn waited_for_alice(t: &CRealigning) -> u64 {
    waited_ms(&t.h, t.b2bua.addr, t.alice.addr())
}

/// The transfer once C's 2xx to the c-realign re-INVITE offered and A holds
/// the a-realign re-INVITE carrying that offer.
async fn a_realigning(name: &str) -> (CRealigning, ServerTxn) {
    let mut t = c_realigning(Harness::with_transit_delay(name, 1), false).await;
    let a_realign = a_realign(&t.alice, &mut t.c_realign).await;
    (t, a_realign)
}

/// A's 491 holds the transfer: her own re-INVITE in the wait draws 491 from
/// `transfer-a-glare-reinvite`, as before the refusal, and the a-realign re-INVITE leaves again within 2 s, the stack not owning her
/// dialog's Call-ID, offering C's offer again. Her 2xx to it completes the
/// transfer.
#[tokio::test(start_paused = true)]
async fn the_transferees_491_is_retried_within_2_s_and_the_transfer_merges() {
    let (mut t, mut a_realign) = a_realigning("reinvite-retry-a-491").await;
    request_pending(&mut a_realign, &t.alice).await;

    let mut alice_reinvite =
        t.alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
    alice_reinvite.expect(491).await;

    let retry = retry_of(&a_realign, &t.alice).await;
    let waited = waited_for_alice(&t);
    assert!(
        NON_OWNER_WAIT_MS.contains(&waited),
        "A's INVITE made her dialog, so the stack waits at most 2 s (RFC 3261 §14.1): {waited} ms"
    );
    a_answers_and_merges(t, retry).await;
}

/// A's UPDATE offer in the wait of the a-realign re-INVITE she refused draws
/// 491 (RFC 3311 §5.2): the re-INVITE's offer is still the stack's, so her
/// offer reaches no one and no answer restates her session before the retry
/// offers it again (RFC 3264 §8). The retry then completes the transfer.
#[tokio::test(start_paused = true)]
async fn the_transferees_update_offer_in_the_wait_draws_491_and_the_retry_merges() {
    let (mut t, mut a_realign) = a_realigning("reinvite-retry-a-update").await;
    request_pending(&mut a_realign, &t.alice).await;

    let mut alice_update = t.alice_dialog.request(InDialogMethod::Update, Some(ALICE_SECOND)).await;
    alice_update.expect(491).await;

    let retry = retry_of(&a_realign, &t.alice).await;
    assert!(NON_OWNER_WAIT_MS.contains(&waited_for_alice(&t)), "the retry waits at most 2 s");
    a_answers_and_merges(t, retry).await;
}

/// A's 500 with `Retry-After: 1` holds the transfer: the a-realign re-INVITE
/// leaves again one second on, and her 2xx to it completes the transfer.
#[tokio::test(start_paused = true)]
async fn the_transferees_500_with_retry_after_is_retried_after_it_and_the_transfer_merges() {
    let (t, mut a_realign) = a_realigning("reinvite-retry-a-500").await;
    retry_after(&mut a_realign, &t.alice, 1).await;

    let retry = retry_of(&a_realign, &t.alice).await;
    assert_eq!(waited_for_alice(&t), 1000, "the retry leaves after the Retry-After");
    a_answers_and_merges(t, retry).await;
}

/// A refuses the a-realign re-INVITE and each of its three retries 491: the
/// fourth 491 is its answer, so C's held ACK answers its offer rejecting every
/// stream and the transfer rolls back (A, B and C BYE'd).
#[tokio::test(start_paused = true)]
async fn the_transferees_491_to_the_third_retry_rolls_the_transfer_back() {
    let (t, mut a_realign) = a_realigning("reinvite-retry-a-491-x4").await;
    for _ in 0..RETRIES {
        request_pending(&mut a_realign, &t.alice).await;
        a_realign = retry_of(&a_realign, &t.alice).await;
        assert!(NON_OWNER_WAIT_MS.contains(&waited_for_alice(&t)), "each retry waits at most 2 s");
    }
    request_pending(&mut a_realign, &t.alice).await;

    target_released(&t.charlie).await;
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert_cdr(&t.b2bua, CdrEventType::Reject, "transfer-rollback-a-realign");
    let _ = t.h.finish().await;
}
