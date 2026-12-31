//! Exchanges that meet while the relay renews a key, or each other: the
//! relay is left holding what was agreed, or no session.

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use b2bua_harness::Renewals;

use crate::rekeyed::{answered, no_key_is_told_at_two_addresses, ours, renewed, Says};
use crate::scene::HOP;
use crate::secured::{every_suite, key, keyed, secured_caller, Secured, GCM_256};

const CALLER: AnchorSideId = AnchorSideId::Caller;

/// Alice's BYE reaches the stack while the relay renews the key her move
/// asked for: the call ends, and the relay is left no session.
#[tokio::test(start_paused = true)]
async fn a_bye_crossing_a_renewal_leaves_no_session() {
    let secured = Secured::new("secured-bye-crosses", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut alices, _) = answered(&secured, Some(&hers), None).await;
    secured.port.answer_renewals(Renewals::GrantedAfter(HOP));
    let moved = Says::plain(1).at(49180).under(&hers).sdp(false);
    let mut reinvite = alices.reinvite(Some(&moved)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true)).await;
    scene.h.advance(HOP / 2).await;
    let invited = alices.local_cseq();
    let mut bye = alices.bye().await;
    reinvite.expect(200).await;
    alices.ack_for(invited, None).await;
    bye.expect(200).await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP * 2).await;
    assert_eq!(renewed(&secured), [CALLER]);
    assert_eq!(secured.anchored.sessions().await, 0);
    no_key_is_told_at_two_addresses(&secured);
    secured.finish().await;
}

/// Both parties move at once: each is refused 491 (RFC 3261 §14.1), and
/// neither side's key is renewed until one tries again alone.
#[tokio::test(start_paused = true)]
async fn moves_that_cross_renew_nothing_until_one_is_taken() {
    let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
    let secured = Secured::new("secured-moves-cross", both).await;
    let scene = &secured.anchored.scene;
    let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x60));
    let (mut alices, mut bobs) = answered(&secured, Some(&hers), Some(&his)).await;
    let told = secured.port.stated();
    let her_move = |nth| Says::plain(nth).at(49180).under(&hers).sdp(false);
    let his_move = Says::plain(1).at(5014).under(&his).sdp(true);
    let mut hers_out = alices.reinvite(Some(&her_move(1))).await;
    let mut his_out = bobs.reinvite(Some(&his_move)).await;
    scene.bob.receive("INVITE").await.respond(491, "Request Pending").await;
    his_out.expect(491).await;
    scene.bob.receive("ACK").await;
    hers_out.expect(491).await;
    scene.h.advance(HOP).await;
    assert_eq!((renewed(&secured), secured.port.stated()), (vec![], told));

    let mut again = alices.reinvite(Some(&her_move(2))).await;
    let answer = Says::plain(2).under(&his).sdp(true);
    scene.bob.receive("INVITE").await.respond(200, "OK").with_sdp(&answer).await;
    again.expect(200).await;
    alices.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(renewed(&secured), [CALLER]);
    let last = secured.port.told(CALLER).pop();
    assert_eq!(last, Some(keyed(&hers, &ours(&secured, CALLER))));
    no_key_is_told_at_two_addresses(&secured);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}
