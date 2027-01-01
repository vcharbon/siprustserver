//! Media security that fails to be negotiated on a secured side (RFC 4568):
//! an offer is refused 488, before the relay is asked for a call's first and
//! with the dialog going on as it was inside one; an answer, which nothing
//! refuses, ends the call. No party is ever spoken to in the clear for it.

use std::time::Duration;

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;

use crate::rekeyed::{answered, ours, reoffers, Says};
use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    key, line, plain, secured_callee, secured_caller, securing, stated, Secured, GCM_128, GCM_256,
    SHA1_80,
};

fn refused(response: &SipResponse, why: &str) {
    assert_eq!(response.reason(), format!("Not Acceptable Here - {why}"), "{why}");
}

/// A caller's first offer that cannot be secured as her side is, one row a
/// reason: 488, the relay asked for no session and nobody called.
#[tokio::test(start_paused = true)]
async fn an_offer_without_srtp_is_refused_488_before_the_relay_is_asked() {
    let good = line(1, GCM_256, &key(GCM_256, 0x10));
    let short = line(1, "AES_CM_128_HMAC_SHA1_32", &key(SHA1_80, 0x10));
    let feedback = securing(OFFER, std::slice::from_ref(&good)).replace("RTP/SAVP", "RTP/SAVPF");
    let rows: [(&str, String, MediaSecurity); 5] = [
        ("no-srtp", OFFER.to_string(), secured_caller()),
        ("no-srtp", format!("{OFFER}{good}\r\n"), secured_caller()),
        ("no-srtp", feedback, secured_caller()),
        ("no-suite", securing(OFFER, &[short]), secured_caller()),
        ("srtp-not-allowed", securing(OFFER, &[good]), secured_callee()),
    ];
    for (row, (why, offer, security)) in rows.into_iter().enumerate() {
        let secured = Secured::new(&format!("secured-refused-{row}"), security).await;
        let scene = &secured.anchored.scene;
        let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
        let mut call = invite.through(scene.b2bua.addr).send().await;
        refused(&call.expect(488).await, why);
        scene.h.advance(HOP).await;
        assert_eq!(secured.anchored.openings().len(), 0, "{why}: the relay is not asked");
        secured.finish().await;
    }
}

/// Offers inside the dialog that would change how a side is secured, in a
/// re-INVITE and in an UPDATE: each is refused 488, the other party and the
/// relay hear nothing of it, and the call goes on to its BYE.
#[tokio::test(start_paused = true)]
async fn a_downgrade_in_a_dialog_is_refused_and_the_call_goes_on() {
    let secured = Secured::new("secured-downgraded", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let offer = securing(OFFER, &[line(1, GCM_256, &hers)]);
    let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    let mut bobs = uas.dialog();
    scene.h.advance(HOP).await;
    let ours = secured.port.granted(AnchorSideId::Caller);
    let commands = secured.anchored.commands().len();

    let rows = [
        ("downgrade", REOFFER.to_string()),
        ("suite-changed", securing(REOFFER, &[line(1, GCM_128, &key(GCM_128, 0x30))])),
        ("own-key-returned", securing(REOFFER, &[line(1, GCM_256, &ours[0])])),
    ];
    for (version, (why, offer)) in (2890844527u64..).zip(&rows) {
        let offer = &offer.replace("2890844527 IN", &format!("{version} IN"));
        let mut reinvite = dialog.reinvite(Some(offer)).await;
        refused(&reinvite.expect(488).await, why);
        let mut update = dialog.request(InDialogMethod::Update, Some(offer)).await;
        refused(&update.expect(488).await, why);
    }
    let his = securing(ANSWER, &[line(1, GCM_256, &key(GCM_256, 0x60))]);
    let his = his.replace("2808844564 IN", "2808844565 IN");
    let mut reinvite = bobs.reinvite(Some(&his)).await;
    refused(&reinvite.expect(488).await, "srtp-not-allowed");
    scene.h.advance(HOP).await;
    assert_eq!(secured.anchored.commands().len(), commands, "the relay is told nothing");
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// A secured party given new keys as it moved offers, as its own, the key of
/// ours it had before: refused 488 as the one in use is, and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_key_of_ours_from_before_a_renewal_is_refused() {
    let secured = Secured::new("secured-former-key", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut dialog, _) = answered(&secured, Some(&hers), None).await;
    let mut former = Vec::new();
    for (version, port) in [(1, 49180), (2, 49190)] {
        former.push(ours(&secured, AnchorSideId::Caller));
        let offer = Says::plain(version).at(port).under(&hers).sdp(false);
        let answer = Says::plain(version).sdp(true);
        reoffers(&secured, &mut dialog, &scene.bob, (&offer, &answer)).await;
    }
    assert!(!former.contains(&ours(&secured, AnchorSideId::Caller)), "her keys were renewed");
    let commands = secured.anchored.commands().len();
    for (version, former) in (3..).zip(&former) {
        let offer = Says::plain(version).at(49190).under(former).sdp(false);
        let mut reinvite = dialog.reinvite(Some(&offer)).await;
        refused(&reinvite.expect(488).await, "own-key-returned");
    }
    assert_eq!(secured.anchored.commands().len(), commands, "the relay is told nothing");
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// The descriptions of a secured callee that answer an offer of `ours`, one
/// line a suite tagged from 1, with no line the negotiation may take.
fn failed_answers(ours: &[String]) -> Vec<(&'static str, String)> {
    let his = key(GCM_256, 0x60);
    let good = line(1, GCM_256, &his);
    vec![
        ("in the clear", ANSWER.to_string()),
        ("no line", securing(ANSWER, &[])),
        ("two lines", securing(ANSWER, &[good, line(2, GCM_128, &key(GCM_128, 0x30))])),
        ("another tag", securing(ANSWER, &[line(2, GCM_256, &his)])),
        ("another suite", securing(ANSWER, &[line(9, SHA1_80, &key(SHA1_80, 0x30))])),
        ("our own key", securing(ANSWER, &[line(1, GCM_256, &ours[0])])),
    ]
}

/// A 200 to the INVITE that fails the negotiation, one row a way: it is
/// acknowledged and the leg ended, the caller gets a final that is no
/// success, and the relay hears of no key.
#[tokio::test(start_paused = true)]
async fn an_answer_that_breaks_the_negotiation_ends_the_call() {
    for row in 0..6 {
        let secured = Secured::new(&format!("secured-failed-{row}"), secured_callee()).await;
        let scene = &secured.anchored.scene;
        let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        let ours = secured.port.granted(AnchorSideId::Callee);
        let (way, answer) = failed_answers(&ours).swap_remove(row);
        uas.respond(200, "OK").with_sdp(&answer).await;
        scene.h.advance(Duration::from_millis(500)).await;
        uas.respond(200, "OK").with_sdp(&answer).await;
        scene.bob.receive("ACK").await;
        scene.bob.receive("BYE").await.respond(200, "OK").await;
        call.expect(503).await;
        assert_eq!(secured.port.told(AnchorSideId::Callee), [], "{way}: the relay is not told");
        let reasons = format!("{:?}", scene.b2bua.cdr_records());
        assert!(reasons.contains("media-keys-refused"), "{way}: {reasons}");
        let bob = scene.bob.addr();
        match way {
            "in the clear" => secured.finish_answered_in_the_clear_by(bob).await,
            _ => secured.finish().await,
        };
    }
}

/// A reliable 183 that fails the negotiation is acknowledged, then the call
/// ends: her final is no success, and his INVITE is cancelled.
#[tokio::test(start_paused = true)]
async fn a_reliable_provisional_that_breaks_the_negotiation_ends_the_call() {
    let secured = Secured::new("secured-failed-183", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.with_header("Supported", "100rel").through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).reliable(1).await;
    scene.bob.receive("PRACK").await.respond(200, "OK").await;
    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    assert_eq!(secured.port.told(AnchorSideId::Callee), []);
    let bob = scene.bob.addr();
    secured.finish_answered_in_the_clear_by(bob).await;
}

/// An unreliable 183 that states no line the negotiation may take tells the
/// relay nothing and ends nothing; the 200 decides.
#[tokio::test(start_paused = true)]
async fn an_unreliable_provisional_that_breaks_it_leaves_the_final_to_decide() {
    let secured = Secured::new("secured-poor-183", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    assert_eq!(stated(call.expect(183).await.body()), plain());
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(AnchorSideId::Callee), []);
    let later = ANSWER.replace("2808844564 IN", "2808844565 IN");
    let answer = securing(&later, &[line(1, GCM_256, &key(GCM_256, 0x60))]);
    uas.respond(200, "OK").with_sdp(&answer).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    let bob = scene.bob.addr();
    secured.finish_answered_in_the_clear_by(bob).await;
}

/// A secured caller answers in her ACK the offer of the callee's 200, in the
/// clear: the call ends on both legs.
#[tokio::test(start_paused = true)]
async fn an_ack_that_breaks_the_negotiation_ends_both_legs() {
    let secured = Secured::new("secured-failed-ack", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let mut call = scene.alice.invite(&scene.bob).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack_with(Some(OFFER)).await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(secured.port.told(AnchorSideId::Caller), []);
    let alice = scene.alice.addr();
    secured.finish_answered_in_the_clear_by(alice).await;
}

/// A secured callee answers a re-INVITE in the clear: the call ends.
#[tokio::test(start_paused = true)]
async fn a_reanswer_that_breaks_the_negotiation_ends_the_call() {
    let secured = Secured::new("secured-failed-reanswer", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let answer = securing(ANSWER, &[line(1, GCM_256, &key(GCM_256, 0x60))]);
    uas.respond(200, "OK").with_sdp(&answer).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let told = secured.port.told(AnchorSideId::Callee);
    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    let answer = ANSWER.replace("2808844564 IN", "2808844565 IN");
    uas.respond(200, "OK").with_sdp(&answer).await;
    let mut bye = scene.bob.receive("BYE").await;
    uas.respond(200, "OK").with_sdp(&answer).await;
    scene.bob.receive("ACK").await;
    bye.respond(200, "OK").await;
    reinvite.expect(487).await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(secured.port.told(AnchorSideId::Callee), told, "the relay is told nothing more");
    let bob = scene.bob.addr();
    secured.finish_answered_in_the_clear_by(bob).await;
}
