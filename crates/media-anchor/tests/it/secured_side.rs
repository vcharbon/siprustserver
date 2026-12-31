//! What each party of a call is given where one side is secured (RFC 4568):
//! the secured party keys the relay granted its side, the plain one no key
//! at all; and the keys the relay is told each side speaks under.

use b2bua::anchor::AnchorSideId;
use b2bua_harness::ToldSecurity;

use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    key, keyed, line, plain, secured_callee, secured_caller, securing, stated, under, Secured,
    GCM_128, GCM_256, SHA1_80,
};

/// The answer [`ANSWER`]'s author gives a second offer.
fn reanswer() -> String {
    ANSWER.replace("2808844564 IN", "2808844565 IN")
}

/// The lines offering `granted`, a key for each suite in order.
fn offered(granted: &[String]) -> Vec<String> {
    let suites = [GCM_256, GCM_128, SHA1_80];
    (1..).zip(suites.iter().zip(granted)).map(|(tag, (suite, key))| line(tag, suite, key)).collect()
}

/// The callee of a plain caller is offered SRTP under every suite the route
/// allows, each with the key the relay granted for it; the line he takes is
/// what the relay is told, and the caller hears of none.
#[tokio::test(start_paused = true)]
async fn a_secured_callee_is_offered_every_suite_in_order() {
    let secured = Secured::new("secured-callee-offered", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let ours = secured.port.granted(AnchorSideId::Callee);
    assert_eq!(stated(uas.request().body()), under(&offered(&ours)));
    let his = key(GCM_128, 0x40);
    uas.respond(200, "OK").with_sdp(&securing(ANSWER, &[line(2, GCM_128, &his)])).await;
    assert_eq!(stated(call.expect(200).await.body()), plain());
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(AnchorSideId::Callee), [keyed(&his, &ours[1])]);
    assert_eq!(secured.port.told(AnchorSideId::Caller), [ToldSecurity::Plain]);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// A secured caller offers a suite the route does not allow, then two it
/// does, under tags of her own: she is answered the first of those two, by
/// its tag and with the relay's key, in the provisional and in the final
/// alike.
#[tokio::test(start_paused = true)]
async fn a_secured_caller_is_answered_the_first_line_she_offered_that_is_allowed() {
    let secured = Secured::new("secured-caller-answered", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(SHA1_80, 0x10);
    let offer = securing(
        OFFER,
        &[
            line(4, "AES_CM_128_HMAC_SHA1_32", &key(SHA1_80, 0x30)),
            line(7, SHA1_80, &hers),
            line(9, GCM_256, &key(GCM_256, 0x50)),
        ],
    );
    let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    assert_eq!(stated(uas.request().body()), plain());
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    let ours = secured.port.granted(AnchorSideId::Caller);
    let answer = under(&[line(7, SHA1_80, &ours[2])]);
    assert_eq!(stated(call.expect(183).await.body()), answer);
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    assert_eq!(stated(call.expect(200).await.body()), answer);
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(AnchorSideId::Caller), [keyed(&hers, &ours[2])]);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// Alice secured and bob plain, then bob secured and alice plain, through
/// the INVITE, a provisional, the answer and a re-INVITE each way: the plain
/// party's every description is RTP in the clear with no key, and the
/// secured party's a line under a key of the relay's, the suite in use kept
/// and stated alone once it is chosen.
#[tokio::test(start_paused = true)]
async fn no_crypto_line_reaches_the_plain_side() {
    for alice_secured in [true, false] {
        let (name, security, side) = if alice_secured {
            ("secured-caller-plain-callee", secured_caller(), AnchorSideId::Caller)
        } else {
            ("secured-callee-plain-caller", secured_callee(), AnchorSideId::Callee)
        };
        let secured = Secured::new(name, security).await;
        let scene = &secured.anchored.scene;
        let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x60));
        let by_alice = |sdp: &str| match alice_secured {
            true => securing(sdp, &[line(1, GCM_256, &hers)]),
            false => sdp.to_string(),
        };
        let by_bob = |sdp: &str| match alice_secured {
            true => sdp.to_string(),
            false => securing(sdp, &[line(1, GCM_256, &his)]),
        };
        let invite = scene.alice.invite(&scene.bob).with_sdp(&by_alice(OFFER));
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        let ours = secured.port.granted(side);
        let one = under(&[line(1, GCM_256, &ours[0])]);
        let (to_alice, to_bob) = match alice_secured {
            true => (one, plain()),
            false => (plain(), one),
        };
        let dialled = if alice_secured { plain() } else { under(&offered(&ours)) };
        assert_eq!(stated(uas.request().body()), dialled, "{name}: the INVITE");
        uas.respond(183, "Session Progress").with_sdp(&by_bob(ANSWER)).await;
        assert_eq!(stated(call.expect(183).await.body()), to_alice, "{name}: the 183");
        uas.respond(200, "OK").with_sdp(&by_bob(ANSWER)).await;
        assert_eq!(stated(call.expect(200).await.body()), to_alice, "{name}: the 200");
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;

        let mut reinvite = dialog.reinvite(Some(&by_alice(REOFFER))).await;
        let mut uas = scene.bob.receive("INVITE").await;
        assert_eq!(stated(uas.request().body()), to_bob, "{name}: alice's re-INVITE");
        uas.respond(200, "OK").with_sdp(&by_bob(&reanswer())).await;
        assert_eq!(stated(reinvite.expect(200).await.body()), to_alice, "{name}: its answer");
        dialog.ack(None).await;
        scene.bob.receive("ACK").await;

        let mut bobs = uas.dialog();
        let offer = reanswer().replace("2808844565 IN", "2808844566 IN");
        let mut reinvite = bobs.reinvite(Some(&by_bob(&offer))).await;
        let mut uas = scene.alice.receive("INVITE").await;
        assert_eq!(stated(uas.request().body()), to_alice, "{name}: bob's re-INVITE");
        uas.respond(200, "OK").with_sdp(&by_alice(REOFFER)).await;
        assert_eq!(stated(reinvite.expect(200).await.body()), to_bob, "{name}: its answer");
        bobs.ack(None).await;
        scene.alice.receive("ACK").await;
        scene.hangup(&mut dialog).await;
        secured.finish().await;
    }
}

/// An offerless INVITE where the callee is secured: he offers in his 2xx,
/// the plain caller is given the offer in the clear, and her answer reaches
/// him in the ACK as one line of his own offer, with the relay's key.
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_is_answered_in_the_ack_on_a_secured_side() {
    let secured = Secured::new("secured-callee-offers", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let mut call = scene.alice.invite(&scene.bob).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let his = key(GCM_128, 0x40);
    let lines = [line(3, GCM_128, &his), line(5, GCM_256, &key(GCM_256, 0x60))];
    uas.respond(200, "OK").with_sdp(&securing(ANSWER, &lines)).await;
    assert_eq!(stated(call.expect(200).await.body()), plain());
    let mut dialog = call.ack_with(Some(OFFER)).await;
    let ours = secured.port.granted(AnchorSideId::Callee);
    let ack = scene.bob.receive("ACK").await;
    assert_eq!(stated(ack.request().body()), under(&[line(3, GCM_128, &ours[1])]));
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(AnchorSideId::Callee), [keyed(&his, &ours[1])]);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// An offerless INVITE of a secured caller: the plain callee's offer in his
/// 2xx reaches her as every suite the route allows, and the line she takes in
/// her ACK is what the relay is told; the callee is answered in the clear.
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_to_a_secured_caller_states_every_suite() {
    let secured = Secured::new("secured-caller-offered", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let mut call = scene.alice.invite(&scene.bob).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let ours = secured.port.granted(AnchorSideId::Caller);
    assert_eq!(stated(call.expect(200).await.body()), under(&offered(&ours)));
    let hers = key(SHA1_80, 0x10);
    let mut dialog = call.ack_with(Some(&securing(OFFER, &[line(3, SHA1_80, &hers)]))).await;
    let ack = scene.bob.receive("ACK").await;
    assert_eq!(stated(ack.request().body()), plain());
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(AnchorSideId::Caller), [keyed(&hers, &ours[2])]);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}
