//! What becomes of the keys of a secured side as its party changes its own
//! key, its address or its direction inside the dialog: a new key of the
//! party's is told the relay once its offer is answered; a party that moves
//! in an offer is answered with a key of the relay's never given before,
//! since a relay starts its packet counter again at a new address; one that
//! moves in an answer, which nothing answers, ends the call.

use b2bua::anchor::AnchorSideId;
use b2bua_harness::{Renewals, ToldSecurity};
use call::features::{RelayFirst18xStrategy, RelayFirst18xTo180Feature};
use sip_message::generators::InDialogMethod;

use crate::rekeyed::{
    answer_of, answered, no_key_is_told_at_two_addresses, ours, renewed, reoffers, Says,
};
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    key, keyed, line, secured_callee, secured_caller, securing, stated, under, Secured, GCM_256,
};

const CALLER: AnchorSideId = AnchorSideId::Caller;
const CALLEE: AnchorSideId = AnchorSideId::Callee;
/// The ports alice and bob move to.
const ALICE_MOVED: u16 = 49180;
const BOB_MOVED: u16 = 5008;

/// Alice repeats her key in a re-INVITE, states another, then a third bob
/// refuses with a 488: the relay hears of the second alone, once, and its own
/// key toward her stays.
#[tokio::test(start_paused = true)]
async fn a_new_key_is_told_once_answered_and_a_repeated_one_is_not() {
    let secured = Secured::new("secured-new-key", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let [first, second, third] = [0x10, 0x40, 0x70].map(|from| key(GCM_256, from));
    let (mut alices, _) = answered(&secured, Some(&first), None).await;
    let before = ours(&secured, CALLER);
    let told = || secured.port.told(CALLER);
    assert_eq!(told(), [keyed(&first, &before)]);

    let repeated = (Says::plain(1).under(&first).sdp(false), Says::plain(1).sdp(true));
    reoffers(&secured, &mut alices, &scene.bob, (&repeated.0, &repeated.1)).await;
    assert_eq!(told().len(), 1, "a repeated key");

    let mut reinvite = alices.reinvite(Some(&Says::plain(2).under(&second).sdp(false))).await;
    let mut asked = scene.bob.receive("INVITE").await;
    scene.h.advance(HOP).await;
    assert_eq!(told().len(), 1, "a new key, not answered yet");
    asked.respond(200, "OK").with_sdp(&Says::plain(2).sdp(true)).await;
    let given = stated(reinvite.expect(200).await.body());
    assert_eq!(given, under(&[line(1, GCM_256, &before)]), "the relay's key stays");
    alices.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(told()[1..], [keyed(&second, &before)], "a new key, answered");

    let mut reinvite = alices.reinvite(Some(&Says::plain(3).under(&third).sdp(false))).await;
    scene.bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    scene.bob.receive("ACK").await;
    reinvite.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(told().len(), 2, "a new key, refused");
    assert_eq!(renewed(&secured), []);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}

/// Alice, then bob, secured, re-offers at a new port, under the key it had
/// and under another: the relay is asked once to renew its keys toward that
/// party before the 200 states one, and hears of the new address under it.
#[tokio::test(start_paused = true)]
async fn a_party_that_moves_is_answered_with_a_new_key_of_ours() {
    for (row, bob, rekeyed) in
        [("caller", false, false), ("caller-rekeyed", false, true), ("callee", true, false)]
    {
        let security = if bob { secured_callee() } else { secured_caller() };
        let secured = Secured::new(&format!("secured-moves-{row}"), security).await;
        let scene = &secured.anchored.scene;
        let (first, other) = (key(GCM_256, 0x10), key(GCM_256, 0x40));
        let (side, port, at) = match bob {
            true => (CALLEE, BOB_MOVED, "198.51.100.20:5008"),
            false => (CALLER, ALICE_MOVED, "192.0.2.10:49180"),
        };
        let keys = if bob { (None, Some(&*first)) } else { (Some(&*first), None) };
        let (mut alices, mut bobs) = answered(&secured, keys.0, keys.1).await;
        let before = secured.port.granted(side);

        let hers = if rekeyed { &other } else { &first };
        let offer = Says::plain(1).at(port).under(hers).sdp(bob);
        let answer = Says::plain(1).sdp(!bob);
        let (by, to) = if bob { (&mut bobs, &scene.alice) } else { (&mut alices, &scene.bob) };
        let mut reinvite = by.reinvite(Some(&offer)).await;
        let mut asked = to.receive("INVITE").await;
        scene.h.advance(HOP).await;
        assert_eq!(renewed(&secured), [], "{row}: not answered yet");
        asked.respond(200, "OK").with_sdp(&answer).await;
        let given = stated(reinvite.expect(200).await.body());
        assert_eq!(renewed(&secured), [side], "{row}: renewed before the 200");
        let after = secured.port.granted(side);
        assert!(after.iter().all(|key| !before.contains(key)), "{row}: a key given before");
        assert_eq!(given, under(&[line(1, GCM_256, &after[0])]), "{row}: the 200");
        by.ack(None).await;
        to.receive("ACK").await;
        scene.h.advance(HOP).await;
        let last = secured.port.stated().into_iter().rfind(|told| told.side == side);
        let last = last.map(|told| (told.rtp, told.security));
        assert_eq!(last, Some((at.parse().unwrap(), keyed(hers, &after[0]))), "{row}");
        no_key_is_told_at_two_addresses(&secured);
        scene.hangup(&mut alices).await;
        secured.finish().await;
    }
}

/// Bob re-INVITEs with no offer and alice, secured, moves in the offer of her
/// 200: his answer reaches her, in the ACK, under a renewed key.
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_that_moves_is_answered_in_the_ack_with_a_new_key() {
    let secured = Secured::new("secured-moves-in-2xx", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut alices, mut bobs) = answered(&secured, Some(&hers), None).await;
    let before = ours(&secured, CALLER);
    let mut reinvite = bobs.reinvite(None).await;
    let mut asked = scene.alice.receive("INVITE").await;
    let moved = Says::plain(1).at(ALICE_MOVED).under(&hers).sdp(false);
    asked.respond(200, "OK").with_sdp(&moved).await;
    reinvite.expect(200).await;
    bobs.ack(Some(&Says::plain(1).sdp(true))).await;
    let ack = scene.alice.receive("ACK").await;
    let after = ours(&secured, CALLER);
    assert_ne!(after, before, "the key alice is answered with");
    assert_eq!(stated(ack.request().body()), under(&[line(1, GCM_256, &after)]));
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(CALLER).last(), Some(&keyed(&hers, &after)));
    no_key_is_told_at_two_addresses(&secured);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}

/// Alice moves in an offer bob refuses: nothing is renewed, and she is heard
/// where she was under the key she had.
#[tokio::test(start_paused = true)]
async fn a_move_that_is_refused_renews_nothing() {
    let secured = Secured::new("secured-moves-refused", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut alices, _) = answered(&secured, Some(&hers), None).await;
    let told = secured.port.stated();
    let moved = Says::plain(1).at(ALICE_MOVED).under(&hers).sdp(false);
    let mut reinvite = alices.reinvite(Some(&moved)).await;
    scene.bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    scene.bob.receive("ACK").await;
    reinvite.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(renewed(&secured), []);
    assert_eq!(secured.port.stated(), told);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}

/// The renewal a move asks for is refused, not answered, granted past its
/// bound, or granted the keys the side had: alice's offer is not accepted,
/// the call ends on both legs, and the relay holds no session.
#[tokio::test(start_paused = true)]
async fn a_move_whose_renewal_fails_ends_the_call() {
    let late = Renewals::GrantedAfter(HOP * 10);
    for how in [Renewals::Refused, Renewals::Unanswered, late, Renewals::Repeated] {
        let secured = Secured::new(&format!("secured-moves-{how:?}"), secured_caller()).await;
        let scene = &secured.anchored.scene;
        let hers = key(GCM_256, 0x10);
        let (mut alices, _) = answered(&secured, Some(&hers), None).await;
        let told = secured.port.stated();
        secured.port.answer_renewals(how);
        let moved = Says::plain(1).at(ALICE_MOVED).under(&hers).sdp(false);
        let mut reinvite = alices.reinvite(Some(&moved)).await;
        let mut uas = scene.bob.receive("INVITE").await;
        let answer = Says::plain(1).sdp(true);
        uas.respond(200, "OK").with_sdp(&answer).await;
        let mut bye = scene.bob.receive("BYE").await;
        uas.respond(200, "OK").with_sdp(&answer).await;
        scene.bob.receive("ACK").await;
        bye.respond(200, "OK").await;
        reinvite.expect(487).await;
        scene.alice.receive("BYE").await.respond(200, "OK").await;
        scene.h.advance(HOP * 20).await;
        assert_eq!(secured.port.stated(), told, "{how:?}: the relay is told nothing more");
        assert_eq!(secured.anchored.sessions().await, 0, "{how:?}: the session is released");
        secured.finish().await;
    }
}

/// Bob re-INVITEs and alice, secured, answers at another address: nothing
/// answers an answer, so no new key could reach her, and the call ends.
#[tokio::test(start_paused = true)]
async fn a_party_that_moves_in_an_answer_ends_the_call() {
    let secured = Secured::new("secured-moves-in-answer", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (_alices, mut bobs) = answered(&secured, Some(&hers), None).await;
    let told = secured.port.stated();
    let mut reinvite = bobs.reinvite(Some(&Says::plain(1).sdp(true))).await;
    let mut asked = scene.alice.receive("INVITE").await;
    let moved = Says::plain(1).at(ALICE_MOVED).under(&hers).sdp(false);
    asked.respond(200, "OK").with_sdp(&moved).await;
    let mut bye = scene.alice.receive("BYE").await;
    asked.respond(200, "OK").with_sdp(&moved).await;
    scene.alice.receive("ACK").await;
    bye.respond(200, "OK").await;
    reinvite.expect(487).await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(renewed(&secured), []);
    assert_eq!(secured.port.stated(), told, "the relay is told nothing more");
    secured.finish().await;
}

/// Alice, secured, holds and resumes: `sendonly`, `inactive`, then the
/// unspecified address. She keeps the relay's key throughout.
#[tokio::test(start_paused = true)]
async fn hold_keeps_a_key() {
    let secured = Secured::new("secured-hold", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut alices, _) = answered(&secured, Some(&hers), None).await;
    let before = ours(&secured, CALLER);
    let says = |nth: u64| Says::plain(nth).under(&hers);
    let offers = [
        (says(1).flowing("sendonly").sdp(false), "recvonly"),
        (says(2).flowing("inactive").sdp(false), "inactive"),
        (says(3).sdp(false).replace("c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0"), "sendrecv"),
        (says(4).sdp(false), "sendrecv"),
    ];
    for (nth, (offer, answer)) in (1..).zip(&offers) {
        let answer = Says::plain(nth).flowing(answer).sdp(true);
        let [_, given] = reoffers(&secured, &mut alices, &scene.bob, (offer, &answer)).await;
        assert_eq!(given, under(&[line(1, GCM_256, &before)]), "offer {nth}");
    }
    assert_eq!(renewed(&secured), []);
    assert_eq!(secured.port.told(CALLER).last(), Some(&keyed(&hers, &before)));
    no_key_is_told_at_two_addresses(&secured);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}

/// Alice's answers in a 200 and in an ACK arrive again once she moved and
/// changed her key: copies of messages already taken
/// (RFC 3261 §13.3.1.4), which end nothing and tell nothing.
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_message_taken_before_a_move_changes_nothing() {
    let secured = Secured::new("secured-stale-copies", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let (first, second) = (key(GCM_256, 0x10), key(GCM_256, 0x40));
    let (mut alices, mut bobs) = answered(&secured, Some(&first), None).await;

    let mut reinvite = bobs.reinvite(Some(&Says::plain(1).sdp(true))).await;
    let mut asked = scene.alice.receive("INVITE").await;
    let taken = Says::plain(1).under(&first).sdp(false);
    asked.respond(200, "OK").with_sdp(&taken).await;
    reinvite.expect(200).await;
    bobs.ack(None).await;
    scene.alice.receive("ACK").await;

    let mut reinvite = alices.reinvite(None).await;
    let mut offering = scene.bob.receive("INVITE").await;
    offering.respond(200, "OK").with_sdp(&Says::plain(2).sdp(true)).await;
    reinvite.expect(200).await;
    let (acked, acknowledged) = (alices.local_cseq(), Says::plain(2).under(&first).sdp(false));
    alices.ack(Some(&acknowledged)).await;
    scene.bob.receive("ACK").await;

    let moved = Says::plain(3).at(ALICE_MOVED).under(&second).sdp(false);
    let answer = Says::plain(3).sdp(true);
    reoffers(&secured, &mut alices, &scene.bob, (&moved, &answer)).await;
    assert_eq!(renewed(&secured), [CALLER]);
    let told = secured.port.stated();
    asked.respond(200, "OK").with_sdp(&taken).await;
    scene.alice.receive("ACK").await;
    alices.ack_for(acked, Some(&acknowledged)).await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.stated(), told);
    assert_eq!(renewed(&secured), [CALLER], "nothing more is renewed");
    scene.hangup(&mut alices).await;
    let alice = scene.alice.addr();
    secured.finish_repeated_by(alice).await;
}

/// A scene whose stack answers a secured callee's early UPDATE itself, its
/// caller shown a 180.
async fn masked(name: &str) -> Secured {
    Secured::routed(name, |features| {
        features.media_security = Some(secured_callee());
        features.relay_first_18x_to_180 = Some(RelayFirst18xTo180Feature {
            strategy: RelayFirst18xStrategy::FakePrack,
            messages: Default::default(),
        });
    })
    .await
}

/// Bob, secured, states a new key in an early UPDATE the stack answers out of
/// the offer he was sent: the relay is told that key, and hears him. Alice's
/// 200 then ends the masking as it would have in the clear.
#[tokio::test(start_paused = true)]
async fn a_new_key_in_an_offer_the_stack_answers_is_told_the_relay() {
    let secured = masked("secured-key-to-the-stack").await;
    let scene = &secured.anchored.scene;
    let (first, second) = (key(GCM_256, 0x60), key(GCM_256, 0xa0));
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.with_header("Supported", "100rel").through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let answer = securing(ANSWER, &[line(1, GCM_256, &first)]);
    uas.respond(183, "Session Progress").with_sdp(&answer).reliable(1).await;
    call.expect(180).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    let given = ours(&secured, CALLEE);
    let mut early = uas.dialog();
    let offer = Says::plain(1).under(&second).sdp(true);
    let mut update = early.request(InDialogMethod::Update, Some(&offer)).await;
    let answered = answer_of(&update.expect(200).await);
    assert_eq!(answered, (200, under(&[line(1, GCM_256, &given)])));
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(CALLEE).last(), Some(&keyed(&second, &given)), "once answered");
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(CALLEE).last(), Some(&keyed(&second, &given)), "in the call");
    assert!(!secured.port.told(CALLER).iter().any(|told| *told != ToldSecurity::Plain));
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// Bob, secured, offers in the clear in an early UPDATE the stack would
/// answer: it is refused 488, and the relay keeps what he was told.
#[tokio::test(start_paused = true)]
async fn an_offer_to_the_stack_that_breaks_the_negotiation_is_refused() {
    let secured = masked("secured-refused-by-the-stack").await;
    let scene = &secured.anchored.scene;
    let his = key(GCM_256, 0x60);
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.with_header("Supported", "100rel").through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let answer = Says::plain(0).under(&his).sdp(true);
    uas.respond(183, "Session Progress").with_sdp(&answer).reliable(1).await;
    call.expect(180).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    let told = secured.port.stated();
    let offer = Says::plain(1).sdp(true);
    let mut early = uas.dialog();
    early.request(InDialogMethod::Update, Some(&offer)).await.expect(488).await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.stated(), told);
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}
