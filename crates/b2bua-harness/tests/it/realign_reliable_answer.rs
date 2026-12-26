//! The realign of the caller A onto a new peer C (RFC 3725 §4.1, flow I)
//! where the answer to an offer comes in a reliable provisional, the 2xx
//! after it carrying no description (RFC 3262 §5, RFC 3261 §13.2.1).
//!
//! ```text
//!   the exchange                       who answers reliably   who is told it
//!   C's offer, in the a-realign        A, in a 183            C, in the ACK of its 2xx
//!   the route's offer, dialling C      C, in a 183            A, in the a-realign
//! ```
//!
//! An answer belongs to the INVITE it answered: one A gave a re-INVITE she
//! then refused is told to no one (RFC 3261 §14.1). A 2xx of C's to the
//! route's offer with no answer in it or before it leaves nothing to offer A:
//! the reroute fails.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to};
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, RouteDecision,
    ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, ReferFeature};
use call::ReleaseEventKind;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::retry_after;
use crate::common::sdp::{apart_from_origin, rejects_every_stream};

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// The release consult and the replacement INVITE are out, inside that
/// INVITE's first retransmission interval.
const PAST_THE_CAP: Duration = Duration::from_millis(60_020);
/// Past every round trip of one step on the harness's 1 ms hops.
const SETTLED: Duration = Duration::from_millis(100);

/// `user`'s description number `version`: one audio stream on `port`.
fn sdp(user: &str, version: u32, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
    )
}

/// The description `txn`'s request carries, apart from its origin.
fn stated(txn: &ServerTxn) -> String {
    apart_from_origin(&String::from_utf8_lossy(txn.request().body()))
}

/// `route` lets the stack transfer the call and has it state `100rel` on its
/// own INVITEs toward A.
fn realigning_reliably(mut route: RouteDecision) -> RouteDecision {
    route.features.refer = Some(ReferFeature::default());
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(AdvertisedCapabilities {
            allow: None,
            supported: Some(vec!["100rel".to_string()]),
            accept: None,
        }),
        toward_originated: None,
        by_kind: Vec::new(),
    });
    route
}

/// The A-B call, its maximum duration routed to C by the release consult.
struct Call {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

/// A, stating `100rel`, INVITEs B and he answers. The release consult's route
/// to C states `body`.
async fn connected(name: &str, body: BodyUpdate) -> Call {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await.transfer_target();
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = realigning_reliably(route_to(&b.ip().to_string(), b.port()));
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_refer(default_call_refer)
        .on_release(move |_req| {
            let mut r = realigning_reliably(route_to(&c.ip().to_string(), c.port()));
            r.update_body = body.clone();
            ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let to_bob = alice.invite(&bob).with_sdp(&sdp("alice", 1, 10000)).through(b2bua.addr);
    let mut call = to_bob.with_header("Supported", "100rel").send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, 20000)).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let bob_dialog = uas.dialog();
    Call { h, b2bua, alice, bob, carol, alice_dialog, bob_dialog }
}

/// `party` answers the offer of `offered` in a reliable 183 numbered `rseq`,
/// which the stack PRACKs.
async fn answers_reliably(offered: &mut ServerTxn, party: &Agent, rseq: u32, answer: &str) {
    offered.respond(183, "Session Progress").reliable(rseq).with_sdp(answer).await;
    party.receive("PRACK").await.respond(200, "OK").await;
}

impl Call {
    /// `party` leaves an offer unanswered, its 2xx carrying no description:
    /// what the scenario is about.
    fn answers_no_offer(&self, party: &str) {
        self.h.waive(
            WaiverScope::rule(
                "final-2xx-answers-the-offer",
                "the party deliberately leaves the offer unanswered; what the others are told is \
                 under test",
            )
            .on_party(party),
        );
    }

    /// The maximum duration fires and C receives its INVITE.
    async fn replacement_dialled(&self) -> ServerTxn {
        self.h.advance(PAST_THE_CAP).await;
        self.carol.receive("INVITE").await
    }

    /// The reroute dials C, which offers in its 200; A receives that offer.
    async fn rerouted_to_a(&self) -> ServerTxn {
        let mut dialled = self.replacement_dialled().await;
        dialled.respond(200, "OK").with_sdp(&sdp("carol", 7, 30000)).await;
        self.alice.receive("INVITE").await
    }

    /// B REFERs A to C, which answers, then offers in its 200 to the offerless
    /// re-INVITE; A receives that offer.
    async fn transferred_to_a(&mut self) -> ServerTxn {
        let c = self.carol.addr();
        let x_api_call = format!(
            r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
            c.ip(),
            c.port()
        );
        let mut refer = self
            .bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:carol@{c}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut dialled = self.carol.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(&sdp("carol", 6, 0)).await;
        self.carol.receive("ACK").await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut c_realign = self.carol.receive("INVITE").await;
        c_realign.respond(200, "OK").with_sdp(&sdp("carol", 7, 30000)).await;
        self.alice.receive("INVITE").await
    }

    /// A's 200 to `realign`, carrying no description, is ACKed; what the ACK
    /// of C's 2xx then states.
    async fn told_to_carol_on_her_bare_200(&self, realign: &mut ServerTxn) -> String {
        realign.respond(200, "OK").await;
        self.alice.receive("ACK").await;
        let ack = self.carol.receive("ACK").await;
        String::from_utf8_lossy(ack.request().body()).into_owned()
    }

    /// B is BYEd, A's BYE reaches C and the call reaps.
    async fn goes_on_with_carol(mut self) {
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let mut bye = self.alice_dialog.bye().await;
        self.carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// A answers C's offer in `realign` in a reliable 183, then sends a bare 200:
/// C is told the answer of her 183.
async fn her_reliable_answer_reaches_carol(t: Call, mut realign: ServerTxn) {
    let hers = sdp("alice", 2, 10010);
    answers_reliably(&mut realign, &t.alice, 1, &hers).await;
    let told = t.told_to_carol_on_her_bare_200(&mut realign).await;
    assert_eq!(apart_from_origin(&told), apart_from_origin(&hers), "A's answer, in C's ACK");
    t.goes_on_with_carol().await;
}

#[tokio::test(start_paused = true)]
async fn the_callers_reliable_answer_reaches_the_replacement() {
    let t = connected("realign-reliable-answer-reroute", BodyUpdate::Keep).await;
    let realign = t.rerouted_to_a().await;
    her_reliable_answer_reaches_carol(t, realign).await;
}

#[tokio::test(start_paused = true)]
async fn the_callers_reliable_answer_reaches_the_transfer_target() {
    let mut t = connected("realign-reliable-answer-transfer", BodyUpdate::Keep).await;
    let realign = t.transferred_to_a().await;
    her_reliable_answer_reaches_carol(t, realign).await;
}

/// A answers the a-realign in a reliable 183, then refuses it for now: the
/// retry she receives is another INVITE.
async fn refused_after_a_reliable_answer(t: &Call) -> ServerTxn {
    let mut realign = t.rerouted_to_a().await;
    answers_reliably(&mut realign, &t.alice, 1, &sdp("alice", 2, 10010)).await;
    retry_after(&mut realign, &t.alice, 1).await;
    t.alice.receive("INVITE").await
}

/// A answers the retry in a reliable 183 of its own: C is told that answer,
/// not the one she gave the re-INVITE she refused.
#[tokio::test(start_paused = true)]
async fn the_answer_to_the_retry_replaces_the_refused_ones() {
    let t = connected("realign-reliable-answer-retry", BodyUpdate::Keep).await;
    let mut retry = refused_after_a_reliable_answer(&t).await;
    let hers = sdp("alice", 3, 10020);
    answers_reliably(&mut retry, &t.alice, 1, &hers).await;
    let told = t.told_to_carol_on_her_bare_200(&mut retry).await;
    assert_eq!(apart_from_origin(&told), apart_from_origin(&hers), "A's last answer, in C's ACK");
    t.goes_on_with_carol().await;
}

/// A never answers the retry's offer: her bare 200 breaks RFC 3264 §5. C is
/// told no session of hers, neither the one she gave the refused re-INVITE
/// nor the one the call was set up with.
#[tokio::test(start_paused = true)]
async fn an_answer_to_a_refused_reinvite_is_told_to_no_one() {
    let t = connected("realign-reliable-answer-refused", BodyUpdate::Keep).await;
    t.answers_no_offer("alice");
    let mut retry = refused_after_a_reliable_answer(&t).await;
    let told = t.told_to_carol_on_her_bare_200(&mut retry).await;
    assert!(rejects_every_stream(&told), "no answer of hers stands: {told:?}");
    t.goes_on_with_carol().await;
}

/// The route's offer to C.
fn substitute() -> BodyUpdate {
    BodyUpdate::Replace(sdp("route", 5, 40000))
}

#[tokio::test(start_paused = true)]
async fn the_replacements_reliable_answer_is_offered_to_the_caller() {
    let t = connected("realign-reliable-answer-substitute", substitute()).await;
    let mut dialled = t.replacement_dialled().await;
    let carols = sdp("carol", 7, 30000);
    answers_reliably(&mut dialled, &t.carol, 1, &carols).await;
    dialled.respond(200, "OK").await;
    let ack = t.carol.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "C answered the route's offer: its ACK is bare");
    let mut realign = t.alice.receive("INVITE").await;
    assert_eq!(stated(&realign), apart_from_origin(&carols), "A is offered C's session");
    realign.respond(200, "OK").with_sdp(&sdp("alice", 2, 10010)).await;
    t.alice.receive("ACK").await;
    t.goes_on_with_carol().await;
}

/// C answers the route's offer nowhere: A is not re-INVITEd, C is ACKed and
/// BYEd, and the reroute fails, ending the call on A and B with one CDR.
#[tokio::test(start_paused = true)]
async fn a_2xx_answering_no_substitute_offer_fails_the_reroute() {
    let t = connected("realign-no-answer-substitute", substitute()).await;
    t.answers_no_offer("carol");
    let mut dialled = t.replacement_dialled().await;
    dialled.respond(200, "OK").await;
    t.h.advance(SETTLED).await;
    let sent_to = |party: &Agent, start: &[u8]| {
        let wire = t.h.wire_entries();
        wire.iter().filter(|e| e.to == party.addr() && e.raw.starts_with(start)).count()
    };
    assert_eq!(sent_to(&t.alice, b"INVITE "), 0, "nothing to offer A: she is not re-INVITEd");
    let ack = t.carol.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "C made no offer: its ACK is bare");
    for party in [&t.carol, &t.alice, &t.bob] {
        party.receive("BYE").await.respond(200, "OK").await;
    }
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let records = t.b2bua.cdr_records();
    assert_eq!(records.len(), 1, "one CDR");
    let failed = |r: &Option<String>| r.as_deref() == Some("release-reroute-failed");
    assert!(records[0].events.iter().any(|e| failed(&e.reason)), "{:?}", records[0].events);
    let _ = t.h.finish().await;
}
