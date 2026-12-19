//! **The dialled INVITE of an anchored call that a survivor re-sends is the
//! one that left.** The primary dials the callee on the relay's callee side
//! and stops, its departure told, before the callee answers. The survivor
//! takes the call over and re-sends the INVITE from the record: a
//! retransmission of the first, byte for byte (RFC 3261 §17.1.1.2), so it
//! names the relay as the first did. The callee's answer then completes the
//! call through the survivor, the audio crosses the relay both ways, and the
//! call's end releases the session.
//!
//! ```text
//!   alice ─INVITE(alice's media)─▶ proxy ─▶ primary ─INVITE(relay, side B)─▶ bob   (silent)
//!                                  ✗ primary killed, its departure told ✗
//!   survivor ─INVITE, the same datagram─▶ bob
//!   bob ─200(bob's media)─▶ survivor ─200(relay, side A)─▶ alice ─ACK─▶ bob
//!   alice ⇄ relay ⇄ bob
//!   alice ─BYE─▶ bob: the session is released
//! ```

use std::net::SocketAddr;

use failover_harness::{assert_call_fully_released, FailoverHarness};
use media_harness::ClipName;
use media_relay_core::Side;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use crate::anchored_relay_support::{
    forwarding, ALICE_MEDIA, ANSWER, ANSWERED_TO_ALICE, BOB_MEDIA, OFFER, OFFERED_TO_BOB,
};
use crate::departure_support::{kill_announced, placed};
use crate::inflight_resend::{
    assert_taken_over_once, bring_up, reboot_and_reclaim, settle_to_one_cdr, split_mut,
    survivor_of, REPLICATE,
};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_survivor_resends_the_dialled_invite_naming_the_relay_as_it_left() {
    let (mut fh, relay) = forwarding("anchored-dialled-invite-resent");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;
    let workers = [w_b1.sip_addr(), w_b2.sip_addr()];

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let mut at_bob = bob.receive("INVITE").await;
    assert_eq!(body(at_bob.request()), OFFERED_TO_BOB, "the primary dials bob on side B");
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(REPLICATE).await;

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let before = kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    assert_taken_over_once(survivor, before);
    let resent = bob.receive("INVITE").await;
    assert_eq!(resent.request().top_via().branch(), at_bob.request().top_via().branch());
    assert_eq!(body(resent.request()), OFFERED_TO_BOB, "the survivor re-sends side B");
    let copies = dialled_copies(&fh, &workers);
    let senders: Vec<SocketAddr> = copies.iter().map(|(from, _)| *from).collect();
    assert!(workers.iter().all(|w| senders.contains(w)), "both nodes sent it: {senders:?}");
    let first = &copies[0].1;
    assert!(copies.iter().all(|(_, raw)| raw == first), "every copy is the first, byte for byte");

    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    let answered = body_of(call.expect(200).await.body());
    let mut dialog = call.ack().await;
    bob.receive_absorbing("ACK", &["INVITE"]).await;
    assert_eq!(answered, ANSWERED_TO_ALICE, "alice is answered side A");
    assert_eq!(relay.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(relay.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()));

    let alice_media = relay.player(&fh, "alice-media", ALICE_MEDIA).await;
    let bob_media = relay.player(&fh, "bob-media", BOB_MEDIA).await;
    let heard = relay.exchange(&fh, &alice_media, &bob_media).await;
    assert_eq!(heard, (Some(ClipName::Bob), Some(ClipName::Alice)), "the audio crosses both ways");
    alice_media.stop().await;
    bob_media.stop().await;

    let mut bye = dialog.bye().await;
    bob.receive_absorbing("BYE", &["INVITE"]).await.respond(200, "OK").await;
    bye.expect(200).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(relay.allocated().len(), 1, "the survivor asks the relay nothing");
    assert_eq!(relay.sessions().await, 0, "the call's end released the session");
    assert_call_fully_released(&[survivor_of(&pri_ord, &w_b1, &w_b2)], &call_ref).await;
    fh.tear_down().await;
    relay.close().await;
    drop(proxy);
}

/// Every INVITE a node of `workers` put on the wire, with its sender: the
/// call's one dialled INVITE and its retransmissions.
fn dialled_copies(fh: &FailoverHarness, workers: &[SocketAddr]) -> Vec<(SocketAddr, Vec<u8>)> {
    let parser = CustomParser::new();
    fh.sip_entries()
        .into_iter()
        .filter(|e| workers.contains(&e.from))
        .filter(|e| {
            matches!(parser.parse(&e.raw), Ok(SipMessage::Request(r)) if *r.method() == Method::Invite)
        })
        .map(|e| (e.from, e.raw))
        .collect()
}

fn body(request: &SipRequest) -> String {
    body_of(request.body())
}

fn body_of(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}
