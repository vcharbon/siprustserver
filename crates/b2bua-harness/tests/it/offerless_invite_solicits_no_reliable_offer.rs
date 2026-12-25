//! **An INVITE with no offer solicits no reliable provisional its author did
//! not solicit.** The offer of a reliable provisional is answered in its PRACK
//! (RFC 3262 §5), and only an author who offered `100rel` has a PRACK to answer
//! it in. So the INVITE this stack sends for one who offered none states no
//! `100rel`, whatever the decision states: the peer offers in its 2xx (RFC 3261
//! §13.2.1) and the author's answer reaches it in the ACK.
//!
//! ```text
//!   INVITE(no offer) → [Supported: 100rel stated by the decision, withheld]
//!     → 183(plain) → 200(offer) → ACK(answer) → BYE
//! ```
//!
//! That holds for the INVITE that dials a leg and for a re-INVITE relayed from
//! either party. An author who offers `100rel` keeps it and answers in a PRACK
//! of its own, and an INVITE that makes an offer carries what the decision
//! states.
//!
//! An author whose own INVITE made an offer PRACKs with no answer: where the
//! route drops that offer, the INVITE dialled states no `100rel` she only
//! supports, and the ACK answers the callee's offer from her description. A
//! `100rel` she requires is kept.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities};
use call::header_update::HeaderUpdate;
use scenario_harness::{callflow, Agent, ClientInvite, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, RSeq};
use sip_message::types::SipResponse;

const ALICE_V1: &str = "v=0\r\no=alice 101 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ALICE_V2: &str = "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const BOB_V1: &str = "v=0\r\no=bob 202 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const BOB_V2: &str = "v=0\r\no=bob 202 2 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

const PEER_RSEQ: u32 = 4711;

/// How the decision states `Supported: 100rel`.
#[derive(Clone, Copy)]
enum Stated {
    /// It does not.
    Nowhere,
    /// Each face's declared set.
    ByTheFaces,
    /// A header statement on the INVITE the route dials.
    OnTheDialledInvite,
}

impl Stated {
    fn apply(self, route: &mut RouteDecision) {
        match self {
            Stated::Nowhere => {}
            Stated::ByTheFaces => {
                let reliable = AdvertisedCapabilities {
                    allow: None,
                    supported: Some(vec!["100rel".to_string()]),
                    accept: None,
                };
                route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
                    toward_originator: Some(reliable.clone()),
                    toward_originated: Some(reliable),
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

    /// The route to `port` with `100rel` as stated.
    fn route(self, port: u16) -> RouteDecision {
        let mut route = route_to("127.0.0.1", port);
        self.apply(&mut route);
        route
    }
}

/// alice, bob and a stack routing every call to bob with `100rel` as `stated`.
async fn scene(name: &str, stated: Stated) -> B2buaScene {
    scene_routing(name, move |bob_port| stated.route(bob_port)).await
}

/// alice, bob and a stack routing every call by `route`, given bob's port.
async fn scene_routing(
    name: &str,
    route: impl Fn(u16) -> RouteDecision + Copy + Send + Sync + 'static,
) -> B2buaScene {
    B2buaScene::on_harness(Harness::with_transit_delay(name, 1), move |bob_port| {
        B2buaSut::builder(Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_req| NewCallResponse::Route(route(bob_port)))
                .build(),
        ))
    })
    .await
}

fn offers_100rel(invite: &ServerTxn) -> bool {
    invite.request().offers_100rel().expect("every option-tag line reads")
}

/// `invite`, whose author offered nothing at all, makes no offer and states no
/// `Supported` line: `100rel` was the only tag the decision stated.
fn assert_solicits_nothing_reliable(invite: &ServerTxn) {
    assert!(invite.request().body().is_empty(), "the INVITE makes no offer");
    assert!(!offers_100rel(invite), "an offerless INVITE offers a 100rel its author never offered");
    let supported: Vec<&str> = invite.request().raw(HeaderName::Supported).collect();
    assert!(supported.is_empty(), "a Supported left naming nothing is stated: {supported:?}");
}

fn body_of(txn: &ServerTxn) -> String {
    String::from_utf8_lossy(txn.request().body()).into_owned()
}

/// alice hangs up on `callee`; the call leaves its CDR and nothing else.
async fn end_with(s: B2buaScene, alice: &mut Dialog, callee: &Agent) {
    callflow::hangup(alice, callee).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _ = s.finish().await;
}

/// [`end_with`] bob.
async fn end(s: B2buaScene, alice: &mut Dialog) {
    s.hangup(alice).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _ = s.finish().await;
}

/// `callee` takes alice's offerless `call`: its INVITE solicits nothing
/// reliable, it sends an ordinary 183 and offers in its 200, and her answer
/// reaches it in the ACK.
async fn offered_in_the_2xx(call: &mut ClientInvite, callee: &Agent) -> Dialog {
    let mut uas = callee.receive("INVITE").await;
    assert_solicits_nothing_reliable(&uas);
    uas.respond(183, "Session Progress").await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    let ok = call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_V1, "the callee's offer");
    let dialog = call.ack_with(Some(ALICE_V1)).await;
    let ack = callee.receive("ACK").await;
    assert_eq!(body_of(&ack), ALICE_V1, "the ACK answers the callee's offer");
    dialog
}

/// alice's offerless INVITE offers no `100rel`, and neither does bob's.
async fn a_call_offered_in_the_2xx(name: &str, stated: Stated) {
    let s = scene(name, stated).await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut dialog = offered_in_the_2xx(&mut call, &s.bob).await;
    end(s, &mut dialog).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_the_face_declares() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-declared", Stated::ByTheFaces).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_the_route_states_on_it() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-on-route", Stated::OnTheDialledInvite).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_invite_states_no_100rel_where_nobody_does() {
    a_call_offered_in_the_2xx("offerless-invite-100rel-nowhere", Stated::Nowhere).await;
}

/// bob refuses alice's offerless call and the decision reroutes it to carol
/// while her INVITE is pending: the INVITE of that leg states no `100rel`
/// either.
#[tokio::test(start_paused = true)]
async fn an_offerless_invite_rerouted_on_failure_states_no_100rel_the_face_declares() {
    let h = Harness::with_transit_delay("offerless-invite-100rel-rerouted", 1);
    let carol = h.agent_auto("carol").await;
    let carol_port = carol.addr().port();
    let s = B2buaScene::on_harness(h, move |bob_port| {
        B2buaSut::builder(Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_req| {
                    let mut route = Stated::ByTheFaces.route(bob_port);
                    route.callback_context = Some("reroute".into());
                    NewCallResponse::Route(route)
                })
                .on_failure(move |_| CallTreatment::Route(Stated::ByTheFaces.route(carol_port)))
                .build(),
        ))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    let mut dialog = offered_in_the_2xx(&mut call, &carol).await;
    end_with(s, &mut dialog, &carol).await;
}

/// alice's INVITE makes an offer and names `100rel` in each of `headers`; the
/// route to bob drops her body. Returns the scene, her call and bob's INVITE,
/// which makes no offer.
async fn a_dropped_offer(name: &str, headers: &[&str]) -> (B2buaScene, ClientInvite, ServerTxn) {
    let s = scene_routing(name, |bob_port| {
        let mut route = Stated::Nowhere.route(bob_port);
        route.update_body = BodyUpdate::Drop;
        route
    })
    .await;
    let mut invite = s.alice.invite(&s.bob).with_sdp(ALICE_V1);
    for header in headers {
        invite = invite.with_header(header, "100rel");
    }
    let call = invite.through(s.b2bua.addr).send().await;
    let uas = s.bob.receive("INVITE").await;
    assert!(uas.request().body().is_empty(), "the route drops alice's offer");
    (s, call, uas)
}

/// bob offers in his 200 to the INVITE alice's offer was dropped from: her ACK
/// is bare, and his answers his offer with the stream she receives on.
async fn answered_from_her_description(s: B2buaScene, mut call: ClientInvite, mut uas: ServerTxn) {
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let ack = body_of(&s.bob.receive("ACK").await);
    assert!(ack.contains("m=audio 10000 "), "the ACK answers bob with alice's stream: {ack:?}");
    end(s, &mut dialog).await;
}

/// The route drops the offer of alice, who names `100rel` in `headers`: bob's
/// INVITE solicits nothing reliable, and he sends an ordinary 183.
async fn a_dropped_offer_solicits_nothing_reliable(name: &str, headers: &[&str]) {
    let (s, mut call, mut uas) = a_dropped_offer(name, headers).await;
    assert!(!offers_100rel(&uas), "bob is asked for a reliable offer alice's PRACK cannot answer");
    assert_solicits_nothing_reliable(&uas);
    uas.respond(183, "Session Progress").await;
    call.expect(183).await;
    answered_from_her_description(s, call, uas).await;
}

#[tokio::test(start_paused = true)]
async fn a_dropped_offer_is_answered_from_her_description() {
    a_dropped_offer_solicits_nothing_reliable("dropped-offer-100rel-nowhere", &[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_dropped_offer_states_no_100rel_its_originator_supports() {
    let headers = ["Supported"];
    a_dropped_offer_solicits_nothing_reliable("dropped-offer-100rel-supported", &headers).await;
}

/// alice requires the `100rel` she supports: she draws no 420, and bob's
/// INVITE states it though her offer is dropped.
#[tokio::test(start_paused = true)]
async fn a_dropped_offer_keeps_the_100rel_its_originator_requires() {
    let headers = ["Supported", "Require"];
    let (s, call, uas) = a_dropped_offer("dropped-offer-100rel-required", &headers).await;
    assert!(offers_100rel(&uas), "the 100rel alice requires reaches bob");
    answered_from_her_description(s, call, uas).await;
}

/// alice's call to bob, her INVITE making the offer, answered with no
/// provisional: her dialog and his.
async fn answered(s: &B2buaScene) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(ALICE_V1).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_V1).await;
    call.expect(200).await;
    let alice = call.ack().await;
    s.bob.receive("ACK").await;
    (alice, uas.dialog())
}

/// The party that sends the re-INVITE.
#[derive(Clone, Copy)]
enum Author {
    Alice,
    Bob,
}

/// On an answered call, `author`'s offerless re-INVITE offers no `100rel`: it
/// reaches the peer stating none, the peer offers in its 200, and the author's
/// answer reaches it in the ACK.
async fn a_reinvite_offered_in_the_2xx(name: &str, stated: Stated, author: Author) {
    let s = scene(name, stated).await;
    let (mut alice, mut bob) = answered(&s).await;
    let (dialog, peer, offer, answer) = match author {
        Author::Alice => (&mut alice, &s.bob, BOB_V2, ALICE_V2),
        Author::Bob => (&mut bob, &s.alice, ALICE_V2, BOB_V2),
    };
    let mut reinvite = dialog.request(InDialogMethod::Invite, None).await;
    let mut at_peer = peer.receive("INVITE").await;
    assert_solicits_nothing_reliable(&at_peer);
    at_peer.respond(183, "Session Progress").await;
    reinvite.expect(183).await;
    at_peer.respond(200, "OK").with_sdp(offer).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), offer, "the peer's offer");
    dialog.ack_for(ok.cseq().seq(), Some(answer)).await;
    let ack = peer.receive("ACK").await;
    assert_eq!(body_of(&ack), answer, "the ACK answers the peer's offer");
    end(s, &mut alice).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_states_no_100rel_the_face_declares() {
    let name = "offerless-reinvite-100rel-declared";
    a_reinvite_offered_in_the_2xx(name, Stated::ByTheFaces, Author::Alice).await;
}

#[tokio::test(start_paused = true)]
async fn a_callees_offerless_reinvite_states_no_100rel_the_face_declares() {
    let name = "callee-offerless-reinvite-100rel-declared";
    a_reinvite_offered_in_the_2xx(name, Stated::ByTheFaces, Author::Bob).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_states_no_100rel_where_nobody_does() {
    let name = "offerless-reinvite-100rel-nowhere";
    a_reinvite_offered_in_the_2xx(name, Stated::Nowhere, Author::Alice).await;
}

/// The number of the reliable provisional its receiver was shown.
fn rseq_of(shown: &SipResponse) -> u32 {
    shown.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value()
}

/// alice's offerless INVITE offers `100rel`: bob's states it, his reliable 183
/// makes the offer, and her PRACK is relayed with her answer.
#[tokio::test(start_paused = true)]
async fn an_offerless_invite_keeps_the_100rel_its_originator_offers() {
    let s = scene("offerless-invite-100rel-offered", Stated::ByTheFaces).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(offers_100rel(&uas), "alice's own 100rel reaches bob");
    uas.respond(183, "Session Progress").reliable(PEER_RSEQ).with_sdp(BOB_V1).await;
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

/// `author`'s offerless re-INVITE offers `100rel`: it reaches the peer stating
/// it, and the author's PRACK is relayed with its answer.
async fn a_reinvite_answered_in_the_prack(name: &str, author: Author) {
    let s = scene(name, Stated::ByTheFaces).await;
    let (mut alice, mut bob) = answered(&s).await;
    let (dialog, peer, offer, answer) = match author {
        Author::Alice => (&mut alice, &s.bob, BOB_V2, ALICE_V2),
        Author::Bob => (&mut bob, &s.alice, ALICE_V2, BOB_V2),
    };
    let mut reinvite =
        dialog.send_request(InDialogMethod::Invite).with_header("Supported", "100rel").send().await;
    let mut at_peer = peer.receive("INVITE").await;
    assert!(offers_100rel(&at_peer), "the author's own 100rel reaches the peer");
    at_peer.respond(183, "Session Progress").reliable(PEER_RSEQ).with_sdp(offer).await;
    let shown = reinvite.expect(183).await;
    let reinvite_cseq = shown.cseq().seq();
    let mut prack = dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{} {reinvite_cseq} INVITE", rseq_of(&shown)))
        .with_sdp(answer)
        .send()
        .await;
    let mut pracked = peer.receive("PRACK").await;
    assert_eq!(body_of(&pracked), answer, "the author's PRACK answers the peer's offer");
    pracked.respond(200, "OK").await;
    prack.expect(200).await;
    at_peer.respond(200, "OK").await;
    reinvite.expect(200).await;
    dialog.ack_for(reinvite_cseq, None).await;
    peer.receive("ACK").await;
    end(s, &mut alice).await;
}

#[tokio::test(start_paused = true)]
async fn an_offerless_reinvite_keeps_the_100rel_its_originator_offers() {
    a_reinvite_answered_in_the_prack("offerless-reinvite-100rel-offered", Author::Alice).await;
}

#[tokio::test(start_paused = true)]
async fn a_callees_offerless_reinvite_keeps_the_100rel_it_offers() {
    a_reinvite_answered_in_the_prack("callee-offerless-reinvite-100rel-offered", Author::Bob).await;
}

/// An INVITE that makes the offer states the `100rel` the decision declares,
/// though alice offered none: bob's reliable 183 carries the answer, which this
/// stack PRACKs, and alice is shown an ordinary 183.
#[tokio::test(start_paused = true)]
async fn an_invite_making_the_offer_states_the_100rel_the_face_declares() {
    let s = scene("offering-invite-100rel-declared", Stated::ByTheFaces).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(ALICE_V1).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(offers_100rel(&uas), "the declared 100rel reaches bob beside the offer");
    uas.respond(183, "Session Progress").reliable(PEER_RSEQ).with_sdp(BOB_V1).await;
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
