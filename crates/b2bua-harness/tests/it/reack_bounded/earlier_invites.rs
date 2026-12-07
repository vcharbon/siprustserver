//! RFC 3261 §13.2.2.4 on a dialog that sent more INVITEs: a client
//! transaction ends at its 2xx (§17.1.1.2), so the next INVITE may leave
//! (§14.1) while the answerer still repeats that 2xx, its ACK lost, for 64·T1
//! (§13.3.1.4). A copy echoes its own INVITE's CSeq and draws the ACK that 2xx
//! drew, as it left, on that 2xx's own count (ADR-0057 §10), as long as the
//! dialog keeps the ACK: for the [`EARLIER_ACKS`] INVITEs before its last,
//! within 64·T1 of the ACK leaving. A copy past either is absorbed and
//! counted.
//!
//! Each round sends its copies, then reads after a settled advance of a few
//! transits. The verdict so depends on no in-order draining of the paused
//! runtime.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::B2buaSut;
use scenario_harness::{Agent, Harness, ServerTxn};

use super::{
    acks_sent, hang_up, ping_pong, send_copy, ANSWER, COMPLIANT_COPIES, OFFER, ROUND_MS, T1,
    TRANSIT_MS,
};

/// The ACKs of earlier INVITEs a dialog keeps, besides its last INVITE's own.
const EARLIER_ACKS: u32 = 4;

/// The callee's retransmission window: a compliant answerer repeats a 2xx
/// for 64·T1 (RFC 3261 §13.3.1.4).
const WINDOW: Duration = Duration::from_millis(64 * 500);

/// `party`'s session description at `version` (RFC 3264 §8: each new offer
/// or answer raises it), on host `192.0.2.<host>` and its own media port.
fn description(party: &str, host: u8, version: u32) -> String {
    let port = u32::from(host) * 1_000 + 2 * version;
    format!(
        "v=0\r\no={party} 1 {version} IN IP4 192.0.2.{host}\r\ns=-\r\nc=IN IP4 192.0.2.{host}\r\n\
         t=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// Alice's description at `version`.
fn alice_at(version: u32) -> String {
    description("alice", 10, version)
}

/// Bob's description at `version`.
fn bob_at(version: u32) -> String {
    description("bob", 20, version)
}

/// Sets up alice → SUT → bob with the initial offer and answer, ACKed:
/// alice's dialog, and bob's server transaction of the INVITE to repeat its
/// 200 on.
async fn established(
    alice: &Agent,
    bob: &Agent,
    b2bua: SocketAddr,
) -> (scenario_harness::Dialog, ServerTxn) {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(b2bua).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    (dialog, uas)
}

/// Alice re-INVITEs with her description at `version`, bob answers 200 with
/// his at `version` and alice ACKs: bob's server transaction, to repeat that
/// 200 on, and the one ACK the SUT at `b2bua` sent bob for it, as it left.
async fn answered_reinvite(
    h: &Harness,
    b2bua: SocketAddr,
    bob: &Agent,
    dialog: &mut scenario_harness::Dialog,
    version: u32,
) -> (ServerTxn, String) {
    let before = h.wire_entries().len();
    let mut reinvite = dialog.reinvite(Some(&alice_at(version))).await;
    let reinvite_cseq = dialog.local_cseq();
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&bob_at(version)).await;
    reinvite.expect(200).await;
    dialog.ack_for(reinvite_cseq, None).await;
    bob.receive("ACK").await;
    let mut acks = acks_sent(h, b2bua, bob.addr(), before);
    assert_eq!(acks.len(), 1, "the re-INVITE's 200 draws one ACK");
    (uas, acks.pop().expect("one ACK"))
}

/// Sends one copy of the 200 `uas` answered with `answer` and returns the
/// ACKs the SUT at `b2bua` sent `answerer` for it, as they left.
async fn acks_for_copy(
    h: &Harness,
    b2bua: SocketAddr,
    answerer: &Agent,
    uas: &mut ServerTxn,
    answer: &str,
) -> Vec<String> {
    let before = h.wire_entries().len();
    send_copy(uas, answer, None).await;
    h.advance(Duration::from_millis(ROUND_MS)).await;
    answerer.drain().await;
    acks_sent(h, b2bua, answerer.addr(), before)
}

/// Advances the paused clock to `at`.
async fn advance_to(h: &Harness, at: tokio::time::Instant) {
    h.advance(at.saturating_duration_since(tokio::time::Instant::now())).await;
}

/// The caller re-INVITEs with an offer, the callee answers 200 and the ACK of
/// it is lost; two more re-INVITEs complete inside T1 (RFC 3261 §14.1: the
/// first one's client transaction has ended). The callee's first repeat of
/// that 200, at T1 (§13.3.1.4), echoes the first re-INVITE's CSeq and draws
/// the ACK that 200 drew, as it left: same branch, same body (§13.2.2.4).
/// Its later copies, at ping-pong pace, are re-ACKed on that 200's own count
/// (ADR-0057 §10).
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_2xx_two_invites_back_draws_its_retained_ack() {
    let h = Harness::with_transit_delay("b2bua-reack-two-invites-back", TRANSIT_MS);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob.addr().port()).start(&h, "b2bua", &at).await;
    let (mut dialog, _) = established(&alice, &bob, b2bua.addr).await;

    let answered = tokio::time::Instant::now();
    let (mut first, first_ack) = answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 2).await;
    answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 3).await;
    answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 4).await;
    assert!(answered.elapsed() < T1, "the three re-INVITEs complete inside T1");

    advance_to(&h, answered + T1).await;
    assert_eq!(
        acks_for_copy(&h, b2bua.addr, &bob, &mut first, &bob_at(2)).await,
        vec![first_ack],
        "the repeat of the 200 two INVITEs back draws the ACK that 200 drew (RFC 3261 §13.2.2.4)"
    );
    assert_eq!(b2bua.metrics().copies_past_schedule_total("2xx"), 0, "no copy is absorbed");

    let pong = ping_pong(&h, b2bua.addr, &bob, &mut first, (&bob_at(2), None)).await;
    assert_eq!(
        pong.re_acks,
        COMPLIANT_COPIES - 1,
        "the copies of the 200 two INVITEs back share one count (ADR-0057 §10)"
    );
    assert_eq!(pong.copies, COMPLIANT_COPIES, "the first copy left un-ACKed ends it");
    assert!(pong.others.is_empty(), "the SUT sends nothing but re-ACKs: {:?}", pong.others);
    assert_eq!(
        b2bua.metrics().copies_past_schedule_total("2xx"),
        1,
        "the absorbed copy is counted"
    );

    hang_up(h, &b2bua, &bob, &mut dialog).await;
}

/// The caller re-INVITEs twice, the ACK of the first one's 200 lost, then a
/// third time, which the callee rejects (488), all inside T1. The dialog's
/// record goes back to the second re-INVITE with the ACKs of the INVITEs
/// before it: the callee's repeat of the first one's 200 at T1 draws the ACK
/// that 200 drew (RFC 3261 §13.2.2.4).
#[tokio::test(start_paused = true)]
async fn a_2xx_two_invites_back_repeated_after_a_rejected_reinvite_draws_its_re_ack() {
    let h = Harness::with_transit_delay("b2bua-reack-two-back-after-rejected", TRANSIT_MS);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob.addr().port()).start(&h, "b2bua", &at).await;
    let (mut dialog, _) = established(&alice, &bob, b2bua.addr).await;

    let answered = tokio::time::Instant::now();
    let (mut first, first_ack) = answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 2).await;
    answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 3).await;
    let mut rejected = dialog.reinvite(Some(&alice_at(4))).await;
    bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    rejected.expect(488).await;
    h.advance(Duration::from_millis(ROUND_MS)).await;
    bob.drain().await;
    assert!(answered.elapsed() < T1, "the three re-INVITEs complete inside T1");

    advance_to(&h, answered + T1).await;
    assert_eq!(
        acks_for_copy(&h, b2bua.addr, &bob, &mut first, &bob_at(2)).await,
        vec![first_ack],
        "the repeat of the first 200 after the rejected re-INVITE draws the ACK it drew"
    );

    hang_up(h, &b2bua, &bob, &mut dialog).await;
}

/// The caller re-INVITEs [`EARLIER_ACKS`] + 1 times. A copy of the 200 to the
/// INVITE [`EARLIER_ACKS`] back still draws the ACK that 200 drew; a copy of
/// the 200 to the initial INVITE, one further back, finds no ACK of it on the
/// record: it answers nothing pending, draws nothing and is counted absorbed.
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_2xx_past_the_kept_acks_is_absorbed() {
    let h = Harness::with_transit_delay("b2bua-reack-past-the-kept-acks", TRANSIT_MS);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob.addr().port()).start(&h, "b2bua", &at).await;
    let (mut dialog, mut initial) = established(&alice, &bob, b2bua.addr).await;

    let (mut oldest_kept, oldest_kept_ack) =
        answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 2).await;
    for version in 3..=EARLIER_ACKS + 2 {
        answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, version).await;
    }

    assert_eq!(
        acks_for_copy(&h, b2bua.addr, &bob, &mut oldest_kept, &bob_at(2)).await,
        vec![oldest_kept_ack],
        "a copy of the 200 {EARLIER_ACKS} INVITEs back draws the ACK that 200 drew"
    );
    let before = h.wire_entries().len();
    send_copy(&mut initial, ANSWER, None).await;
    h.advance(Duration::from_millis(ROUND_MS)).await;
    bob.drain().await;
    let sent = h.wire_entries().into_iter().skip(before).filter(|e| e.from == b2bua.addr).count();
    assert_eq!(sent, 0, "the copy past the kept ACKs answers nothing pending and draws nothing");
    assert_eq!(
        b2bua.metrics().copies_past_schedule_total("2xx"),
        1,
        "the absorbed copy is counted"
    );
    assert_eq!(b2bua.metrics().repl_quiet_turns_total("absorbed-copy"), 1, "a quiet turn");

    hang_up(h, &b2bua, &bob, &mut dialog).await;
}

/// Two re-INVITEs follow the caller's first; every ACK sent to the callee is
/// lost. A copy of the first re-INVITE's 200 a second inside the callee's
/// 64·T1 window draws the ACK that 200 drew; copies of it and of the second
/// re-INVITE's 200 a second past that window, which no compliant answerer
/// sends, draw nothing and are counted absorbed.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_earlier_2xx_past_its_window_is_absorbed() {
    let h = Harness::with_transit_delay("b2bua-reack-past-the-window", TRANSIT_MS);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &at)
        .await;
    let (mut dialog, _) = established(&alice, &bob, b2bua.addr).await;

    let answered = tokio::time::Instant::now();
    let (mut first, first_ack) = answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 2).await;
    let (mut second, _) = answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 3).await;
    answered_reinvite(&h, b2bua.addr, &bob, &mut dialog, 4).await;

    advance_to(&h, answered + WINDOW - Duration::from_secs(1)).await;
    assert_eq!(
        acks_for_copy(&h, b2bua.addr, &bob, &mut first, &bob_at(2)).await,
        vec![first_ack],
        "a copy inside the window draws the ACK the 200 drew"
    );

    advance_to(&h, answered + WINDOW + Duration::from_secs(1)).await;
    let before = h.wire_entries().len();
    send_copy(&mut first, &bob_at(2), None).await;
    send_copy(&mut second, &bob_at(3), None).await;
    h.advance(Duration::from_millis(ROUND_MS)).await;
    bob.drain().await;
    let sent = h.wire_entries().into_iter().skip(before).filter(|e| e.from == b2bua.addr).count();
    assert_eq!(sent, 0, "copies past the window draw nothing");
    assert_eq!(
        b2bua.metrics().copies_past_schedule_total("2xx"),
        2,
        "both copies past the window are counted"
    );

    hang_up(h, &b2bua, &bob, &mut dialog).await;
}
