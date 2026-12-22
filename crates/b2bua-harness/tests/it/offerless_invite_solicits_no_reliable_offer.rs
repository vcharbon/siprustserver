//! **An INVITE with no offer solicits no reliable provisional its originator
//! did not solicit.** The offer of a reliable provisional is answered in its
//! PRACK (RFC 3262 §5), and only an originator who offered `100rel` has a PRACK
//! to answer it in. So the INVITE this stack sends for one who offered none
//! states no `100rel`, whatever the decision states: the callee offers in its
//! 2xx (RFC 3261 §13.2.1) and the originator's answer reaches it in the ACK.
//!
//! ```text
//!   INVITE(no offer) → [Supported: 100rel stated by the decision, withheld]
//!     → 183(plain) → 200(offer) → ACK(answer) → BYE
//! ```
//!
//! An originator who offers `100rel` keeps it and answers in her own PRACK, and
//! an INVITE that makes an offer carries what the decision states.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities};
use call::header_update::HeaderUpdate;
use scenario_harness::{Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::types::SipResponse;

const ALICE_V1: &str = "v=0\r\no=alice 101 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ALICE_V2: &str = "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const BOB_V1: &str = "v=0\r\no=bob 202 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const BOB_V2: &str = "v=0\r\no=bob 202 2 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

const BOB_RSEQ: u32 = 4711;

/// How the decision states `Supported: 100rel` toward the callee.
#[derive(Clone, Copy)]
enum Stated {
    /// It does not.
    Nowhere,
    /// The originated face's declared set.
    ByTheFace,
    /// A header statement on the INVITE the route dials.
    OnTheDialledInvite,
}

impl Stated {
    fn apply(self, route: &mut RouteDecision) {
        match self {
            Stated::Nowhere => {}
            Stated::ByTheFace => {
                route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
                    toward_originator: None,
                    toward_originated: Some(AdvertisedCapabilities {
                        allow: None,
                        supported: Some(vec!["100rel".to_string()]),
                        accept: None,
                    }),
                    by_kind: Vec::new(),
                });
            }
            Stated::OnTheDialledInvite => {
                route
                    .update_headers
                    .get_or_insert_with(Default::default)
                    .insert("Supported".to_string(), HeaderUpdate::line("100rel"));
            }
        }
    }
}

/// alice, bob and a stack routing every call to bob with `100rel` as `stated`.
async fn scene(name: &str, stated: Stated) -> B2buaScene {
    B2buaScene::on_harness(Harness::with_transit_delay(name, 1), move |bob_port| {
        B2buaSut::builder(Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_req| {
                    let mut route = route_to("127.0.0.1", bob_port);
                    stated.apply(&mut route);
                    NewCallResponse::Route(route)
                })
                .build(),
        ))
    })
    .await
}

fn offers_100rel(invite: &ServerTxn) -> bool {
    invite.request().offers_100rel().expect("every option-tag line reads")
}

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

/// alice hangs up; the call leaves its CDR and nothing else.
async fn end(s: B2buaScene, alice: &mut Dialog) {
    s.hangup(alice).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _ = s.finish().await;
}

/// alice's offerless INVITE offers no `100rel`: bob's states none either, so he
/// sends an ordinary 183 and offers in his 200, and her answer reaches him in
/// the ACK.
async fn a_call_offered_in_the_2xx(name: &str, stated: Stated) {
    let s = scene(name, stated).await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(uas.request().body().is_empty(), "bob's INVITE makes no offer");
    assert!(!offers_100rel(&uas), "an offerless INVITE offers bob a 100rel alice never offered");
    uas.respond(183, "Session Progress").await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    let ok = call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_V1, "bob's offer");
    let mut dialog = call.ack_with(Some(ALICE_V1)).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(body_of(&ack), ALICE_V1, "the ACK answers bob's offer");
    end(s, &mut dialog).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_the_face_declares() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-declared", Stated::ByTheFace).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_the_route_states_on_it() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-on-route", Stated::OnTheDialledInvite).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_where_nobody_does() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-nowhere", Stated::Nowhere).await;
}

/// alice's call to bob, her INVITE making the offer, answered with no
/// provisional.
async fn answered(s: &B2buaScene) -> Dialog {
    let mut call = s.alice.invite(&s.bob).with_sdp(ALICE_V1).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    s.bob.receive("ACK").await;
    dialog
}

/// On an answered call, alice's offerless re-INVITE offers no `100rel`: it
/// reaches bob stating none, he offers in his 200, and her answer reaches him
/// in the ACK.
async fn a_reinvite_offered_in_the_2xx(name: &str, stated: Stated) {
    let s = scene(name, stated).await;
    let mut dialog = answered(&s).await;
    let mut reinvite = dialog.request(InDialogMethod::Invite, None).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert!(at_bob.request().body().is_empty(), "bob's re-INVITE makes no offer");
    assert!(
        !offers_100rel(&at_bob),
        "an offerless re-INVITE offers bob a 100rel alice never offered"
    );
    at_bob.respond(183, "Session Progress").await;
    reinvite.expect(183).await;
    at_bob.respond(200, "OK").with_sdp(BOB_V2).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_V2, "bob's offer");
    dialog.ack_for(ok.cseq().seq(), Some(ALICE_V2)).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(body_of(&ack), ALICE_V2, "the ACK answers bob's offer");
    end(s, &mut dialog).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_states_no_100rel_the_face_declares() {
    a_reinvite_offered_in_the_2xx("offerless-reinvite-100rel-declared", Stated::ByTheFace).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_states_no_100rel_where_nobody_does() {
    a_reinvite_offered_in_the_2xx("offerless-reinvite-100rel-nowhere", Stated::Nowhere).await;
}

/// The number of the reliable provisional alice was shown.
fn rseq_of(shown: &SipResponse) -> u32 {
    shown.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

/// alice's offerless INVITE offers `100rel`: bob's states it, his reliable 183
/// makes the offer, and her PRACK is relayed with her answer.
#[tokio::test(start_paused = true)]
async fn an_offerless_invite_keeps_the_100rel_its_originator_offers() {
    let s = scene("offerless-invite-100rel-offered", Stated::ByTheFace).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(offers_100rel(&uas), "alice's own 100rel reaches bob");
    uas.respond(183, "Session Progress").reliable(BOB_RSEQ).with_sdp(BOB_V1).await;
    let shown = call.expect(183).await;
    let answer = ("application/sdp".to_string(), ALICE_V1.as_bytes().to_vec());
    let (mut prack, _) =
        call.try_prack_carrying(&shown, Some(answer)).await.expect("alice PRACKs the 183");
    let mut at_bob = s.bob.receive("PRACK").await;
    assert_eq!(body_of(&at_bob), ALICE_V1, "her PRACK answers bob's offer");
    at_bob.respond(200, "OK").await;
    prack.expect(200).await;
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    end(s, &mut dialog).await;
}

/// alice's offerless re-INVITE offers `100rel`: it reaches bob stating it, and
/// her PRACK is relayed with her answer.
#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_keeps_the_100rel_its_originator_offers() {
    let s = scene("offerless-reinvite-100rel-offered", Stated::ByTheFace).await;
    let mut dialog = answered(&s).await;
    let mut reinvite =
        dialog.send_request(InDialogMethod::Invite).with_header("Supported", "100rel").send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert!(offers_100rel(&at_bob), "alice's own 100rel reaches bob");
    at_bob.respond(183, "Session Progress").reliable(BOB_RSEQ).with_sdp(BOB_V2).await;
    let shown = reinvite.expect(183).await;
    let reinvite_cseq = shown.cseq().seq();
    let mut prack = dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{} {reinvite_cseq} INVITE", rseq_of(&shown)))
        .with_sdp(ALICE_V2)
        .send()
        .await;
    let mut pracked = s.bob.receive("PRACK").await;
    assert_eq!(body_of(&pracked), ALICE_V2, "her PRACK answers bob's offer");
    pracked.respond(200, "OK").await;
    prack.expect(200).await;
    at_bob.respond(200, "OK").await;
    reinvite.expect(200).await;
    dialog.ack_for(reinvite_cseq, None).await;
    s.bob.receive("ACK").await;
    end(s, &mut dialog).await;
}

/// An INVITE that makes the offer states the `100rel` the decision declares,
/// though alice offered none: bob's reliable 183 carries the answer, which this
/// stack PRACKs, and alice is shown an ordinary 183.
#[tokio::test(start_paused = true)]
async fn an_invite_making_the_offer_states_the_100rel_the_face_declares() {
    let s = scene("offering-invite-100rel-declared", Stated::ByTheFace).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(ALICE_V1).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(offers_100rel(&uas), "the declared 100rel reaches bob beside the offer");
    uas.respond(183, "Session Progress").reliable(BOB_RSEQ).with_sdp(BOB_V1).await;
    let shown = call.expect(183).await;
    assert!(shown.header::<RSeq>().is_none(), "alice offered no 100rel: an ordinary 183");
    let mut prack = s.bob.receive("PRACK").await;
    assert!(prack.request().body().is_empty(), "the 183 carried an answer: a bare PRACK");
    prack.respond(200, "OK").await;
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    end(s, &mut dialog).await;
}
