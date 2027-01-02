//! What the B2BUA counts and records of a secured side: each description
//! refused for its keys by the side it came on and why, each renewal by what
//! it was owed for, and in the media record how each side was secured.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorSideId, KeyRenewals, KeysRefusedCounts, MediaSecurity, RelayCounts, DEFAULT_RECORD_BOUND,
};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut, Renewals};
use serde_json::Value;
use sip_message::generators::InDialogMethod;

use crate::media_record::Kept;
use crate::rekeyed::{answered, reoffers, Says};
use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    key, line, secured_callee, secured_caller, securing, Secured, GCM_128, GCM_256,
};
use crate::secured_reroute::{routed_again, CAROL_ANSWER};

const CALLER: AnchorSideId = AnchorSideId::Caller;
const CALLEE: AnchorSideId = AnchorSideId::Callee;

fn counts(secured: &Secured) -> RelayCounts {
    secured.anchored.scene.b2bua.relay_counts().expect("the worker is given the relay")
}

/// The refusals of `counted` that are not zero.
fn refusals(counted: &KeysRefusedCounts) -> Vec<(AnchorSideId, &'static str, u64)> {
    counted.rows().filter(|(.., n)| *n > 0).collect()
}

/// A caller's first offer, refused before the relay is asked.
#[tokio::test(start_paused = true)]
async fn a_first_offer_refused_is_counted_on_the_callers_side() {
    let secured = Secured::new("secured-counted-first", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    invite.through(scene.b2bua.addr).send().await.expect(488).await;
    assert_eq!(refusals(&counts(&secured).keys_refused), [(CALLER, "no-srtp", 1)]);
    secured.finish().await;
}

/// Offers refused inside the dialog, of either side and by either method; an
/// offer taken counts nothing.
#[tokio::test(start_paused = true)]
async fn an_offer_refused_in_a_dialog_is_counted_once_on_its_side() {
    let secured = Secured::new("secured-counted-dialog", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let offer = securing(OFFER, &[line(1, GCM_256, &key(GCM_256, 0x10))]);
    let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    scene.bob.receive("ACK").await;
    assert_eq!(refusals(&counts(&secured).keys_refused), []);

    hers.reinvite(Some(REOFFER)).await.expect(488).await;
    hers.request(InDialogMethod::Update, Some(REOFFER)).await.expect(488).await;
    let his = securing(ANSWER, &[line(1, GCM_256, &key(GCM_256, 0x60))]);
    let his = his.replace("2808844564 IN", "2808844565 IN");
    uas.dialog().reinvite(Some(&his)).await.expect(488).await;
    let refused = refusals(&counts(&secured).keys_refused);
    assert_eq!(refused, [(CALLER, "downgrade", 2), (CALLEE, "srtp-not-allowed", 1)]);
    scene.hangup(&mut hers).await;
    secured.finish().await;
}

/// An offer no suite serves that crosses the other party's draws 491: what
/// refused it was not its keys.
#[tokio::test(start_paused = true)]
async fn an_offer_refused_for_another_reason_than_its_keys_is_not_counted() {
    let secured = Secured::new("secured-counted-crossing", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let (mut alices, mut bobs) = answered(&secured, Some(&hers), None).await;
    let mut his = bobs.reinvite(Some(&Says::plain(1).sdp(true))).await;
    let mut asked = scene.alice.receive("INVITE").await;
    alices.reinvite(Some(&Says::plain(1).sdp(false))).await.expect(491).await;
    asked.respond(488, "Not Acceptable Here").await;
    scene.alice.receive("ACK").await;
    his.expect(488).await;
    assert_eq!(refusals(&counts(&secured).keys_refused), []);
    scene.hangup(&mut alices).await;
    secured.finish().await;
}

/// An answer nothing refuses, whose call ends.
#[tokio::test(start_paused = true)]
async fn an_answer_that_ends_the_call_is_counted_on_its_side() {
    let secured = Secured::new("secured-counted-answer", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let other_tag = securing(ANSWER, &[line(3, GCM_128, &key(GCM_128, 0x60))]);
    uas.respond(200, "OK").with_sdp(&other_tag).await;
    scene.h.advance(Duration::from_millis(500)).await;
    uas.respond(200, "OK").with_sdp(&other_tag).await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    call.expect(503).await;
    assert_eq!(refusals(&counts(&secured).keys_refused), [(CALLEE, "bad-answer", 1)]);
    secured.finish().await;
}

/// A renewal is counted by what it was owed for, whatever its outcome: a leg
/// dialled, a party that moved.
#[tokio::test(start_paused = true)]
async fn a_renewal_is_counted_by_its_cause_and_its_outcome() {
    for granted in [true, false] {
        let of = |dialled, moved| KeyRenewals { dialled, moved };
        let by_outcome = |one| if granted { (one, of(0, 0)) } else { (of(0, 0), one) };
        let renewals = |secured: &Secured| {
            let counts = counts(secured);
            (counts.renewals_granted, counts.renewals_refused)
        };
        let how = if granted { Renewals::Granted } else { Renewals::Refused };

        let name = format!("secured-counted-dialled-{granted}");
        let secured = Secured::deciding(&name, routed_again([true, false])).await;
        secured.port.answer_renewals(how);
        let scene = &secured.anchored.scene;
        let carol = scene.h.agent("carol", "127.0.0.1:5071").await;
        let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
        let mut call = invite.through(scene.b2bua.addr).send().await;
        scene.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
        scene.bob.receive("ACK").await;
        if granted {
            carol.receive("INVITE").await.respond(200, "OK").with_sdp(CAROL_ANSWER).await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            carol.receive("ACK").await;
            let mut bye = dialog.bye().await;
            carol.receive("BYE").await.respond(200, "OK").await;
            bye.expect(200).await;
        } else {
            call.expect(503).await;
        }
        assert_eq!(renewals(&secured), by_outcome(of(1, 0)));
        secured.finish().await;

        let name = format!("secured-counted-moved-{granted}");
        let secured = Secured::new(&name, secured_caller()).await;
        let scene = &secured.anchored.scene;
        let hers = key(GCM_256, 0x10);
        let (mut alices, _) = answered(&secured, Some(&hers), None).await;
        secured.port.answer_renewals(how);
        let moved = Says::plain(1).at(49180).under(&hers).sdp(false);
        let answer = Says::plain(1).sdp(true);
        if granted {
            reoffers(&secured, &mut alices, &scene.bob, (&moved, &answer)).await;
            scene.hangup(&mut alices).await;
        } else {
            let mut reinvite = alices.reinvite(Some(&moved)).await;
            let mut asked = scene.bob.receive("INVITE").await;
            asked.respond(200, "OK").with_sdp(&answer).await;
            let mut bye = scene.bob.receive("BYE").await;
            asked.respond(200, "OK").with_sdp(&answer).await;
            scene.bob.receive("ACK").await;
            bye.respond(200, "OK").await;
            reinvite.expect(487).await;
            scene.alice.receive("BYE").await.respond(200, "OK").await;
        }
        assert_eq!(renewals(&secured), by_outcome(of(0, 1)));
        secured.finish().await;
    }
}

/// The record of a call says of each side whether it was SRTP and under which
/// suite, one never spoken to under any stating none; no key is in it.
#[tokio::test(start_paused = true)]
async fn the_media_record_says_how_each_side_was_secured() {
    let rows: [(&str, MediaSecurity, [Option<&str>; 2]); 2] = [
        ("caller", secured_caller(), [Some(GCM_128), None]),
        ("callee", secured_callee(), [None, Some(GCM_256)]),
    ];
    for (side, security, suites) in rows {
        let sink = Arc::new(Kept::default());
        let kept = sink.clone();
        let build = move |port| {
            let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
                let mut route = route_to("127.0.0.1", port);
                route.features.media_security = Some(security.clone());
                NewCallResponse::Route(route)
            });
            let records = B2buaSut::builder(Arc::new(decision.build()));
            records.keep_terminated_calls().relay_records(kept, DEFAULT_RECORD_BOUND)
        };
        let secured = Secured::deciding(&format!("secured-recorded-{side}"), build).await;
        let scene = &secured.anchored.scene;
        let stating = |sdp: &str, suite: Option<&str>| match suite {
            Some(suite) => securing(sdp, &[line(1, suite, &key(suite, 0x10))]),
            None => sdp.to_string(),
        };
        let offer = stating(OFFER, suites[0]);
        let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(&stating(ANSWER, suites[1])).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        scene.h.advance(HOP).await;
        scene.hangup(&mut dialog).await;
        scene.h.advance(HOP).await;
        settle_until(|| !sink.records().is_empty()).await;
        let record = serde_json::to_value(&sink.records()[0]).unwrap();
        for (name, suite) in ["caller", "callee"].into_iter().zip(suites) {
            let media = &record[name];
            assert_eq!(media["security"], if suite.is_some() { "srtp" } else { "rtp" }, "{name}");
            assert_eq!(media.get("suite").and_then(Value::as_str), suite, "{side}: {name}");
            assert_eq!(media["direction"], "sendrecv", "{side}: {name}");
            assert!(media["received"]["packets"].is_u64(), "{side}: {name}");
        }
        assert!(!record.to_string().contains("sealed:"), "{side}: a handle");
        secured.finish().await;
    }
}
