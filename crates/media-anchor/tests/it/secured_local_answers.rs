//! The answers the stack composes of descriptions it holds, on a call one of
//! whose sides is secured: composed as in the clear, each party then given
//! its own side's transport and keys.

use b2bua::anchor::AnchorSideId;
use call::features::{RelayFirst18xStrategy, RelayFirst18xTo180Feature};
use sip_message::generators::InDialogMethod;

use crate::scene::{ANSWER, OFFER};
use crate::secured::{
    key, line, plain, secured_callee, secured_caller, securing, stated, under, Secured, GCM_256,
};

/// Bob's reliable 183 is masked from alice and acknowledged by the stack,
/// which answers his early UPDATE out of the offer he was sent: whichever
/// side is secured, his 200 and hers state what their own sides do.
#[tokio::test(start_paused = true)]
async fn an_early_update_the_stack_answers_is_answered_on_each_partys_side() {
    for callee in [true, false] {
        let name = if callee { "secured-callee-updates" } else { "secured-caller-updated" };
        let security = if callee { secured_callee() } else { secured_caller() };
        let secured = Secured::routed(name, move |features| {
            features.media_security = Some(security.clone());
            features.relay_first_18x_to_180 = Some(RelayFirst18xTo180Feature {
                strategy: RelayFirst18xStrategy::FakePrack,
                messages: Default::default(),
            });
        })
        .await;
        let scene = &secured.anchored.scene;
        let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x60));
        let keyed = |sdp: &str, tag: u32, key: &str| securing(sdp, &[line(tag, GCM_256, key)]);
        let offer = if callee { OFFER.to_string() } else { keyed(OFFER, 6, &hers) };
        let by_bob = |sdp: &str, tag| if callee { keyed(sdp, tag, &his) } else { sdp.to_string() };

        let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
        let mut call =
            invite.with_header("Supported", "100rel").through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        uas.respond(183, "Session Progress").with_sdp(&by_bob(ANSWER, 1)).reliable(1).await;
        call.expect(180).await;
        scene.bob.receive("PRACK").await.respond(200, "OK").await;
        let mut early = uas.dialog();
        let moved = ANSWER.replace("2808844564 IN", "2808844565 IN");
        let mut update = early.request(InDialogMethod::Update, Some(&by_bob(&moved, 4))).await;
        let answered = stated(update.expect(200).await.body());
        uas.respond(200, "OK").await;
        let given = stated(call.expect(200).await.body());
        let (to_bob, to_alice) = match callee {
            true => {
                let ours = secured.port.granted(AnchorSideId::Callee);
                (under(&[line(4, GCM_256, &ours[0])]), plain())
            }
            false => {
                let ours = secured.port.granted(AnchorSideId::Caller);
                (plain(), under(&[line(6, GCM_256, &ours[0])]))
            }
        };
        assert_eq!(answered, to_bob, "{name}: the answer to bob's UPDATE");
        assert_eq!(given, to_alice, "{name}: alice's 200");
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        scene.hangup(&mut dialog).await;
        secured.finish().await;
    }
}
