//! The release reroute of a call whose provisionals reach the caller A masked
//! (`relay_first_18x_to_180`). The mask decides which dialog of A's a callee's
//! 2xx answers, so it speaks of her INVITE alone: once that INVITE holds its
//! final, the replacement C's 2xx is the reroute's, which offers A the session
//! C described in a re-INVITE (RFC 3725 §4.1).

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::{Relay18xMessages, RelayFirst18xStrategy, RelayFirst18xTo180Feature};
use call::ReleaseEventKind;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};

use crate::common::sdp::apart_from_origin;

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// The release consult and the replacement INVITE are out, inside that
/// INVITE's first retransmission interval.
const PAST_THE_CAP: Duration = Duration::from_millis(60_020);

/// `user`'s description number `version`: one audio stream on `port`.
fn sdp(user: &str, version: u32, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
    )
}

/// The A-B call past its maximum duration, C holding its INVITE.
struct Rerouting {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    dialled: ServerTxn,
}

/// A, stating `100rel`, INVITEs B under `strategy`, hears his 180 and is answered; the release
/// consult's route to C states `body`.
async fn rerouting(name: &str, strategy: RelayFirst18xStrategy, body: BodyUpdate) -> Rerouting {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let masked = RelayFirst18xTo180Feature { strategy, messages: Relay18xMessages::First };
    let on_release = masked.clone();
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&b.ip().to_string(), b.port());
            r.features.relay_first_18x_to_180 = Some(masked.clone());
            r.features.platform.max_duration_ms = CAP.as_millis() as i64;
            r.callback_context = Some("ctx-release".into());
            r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(r)
        })
        .on_release(move |_req| {
            let mut r = route_to(&c.ip().to_string(), c.port());
            r.features.relay_first_18x_to_180 = Some(on_release.clone());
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
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, 20000)).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    h.advance(PAST_THE_CAP).await;
    let dialled = carol.receive("INVITE").await;
    Rerouting { h, b2bua, alice, bob, carol, alice_dialog, dialled }
}

impl Rerouting {
    /// A is re-INVITEd with C's session `carols` and answers `hers`; B is
    /// BYEd, A's BYE reaches C and the call reaps with one CDR. What the ACK
    /// of C's 2xx stated.
    async fn completes(mut self, carols: &str, hers: &str) -> String {
        let mut realign = self.alice.receive("INVITE").await;
        let offered = String::from_utf8_lossy(realign.request().body()).into_owned();
        assert_eq!(apart_from_origin(&offered), apart_from_origin(carols), "C's session, to A");
        realign.respond(200, "OK").with_sdp(hers).await;
        self.alice.receive("ACK").await;
        let ack = self.carol.receive("ACK").await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let mut bye = self.alice_dialog.bye().await;
        self.carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        assert_eq!(self.b2bua.cdr_records().len(), 1, "one CDR");
        let _ = self.h.finish().await;
        String::from_utf8_lossy(ack.request().body()).into_owned()
    }
}

/// C rings, then offers in its 200: A's answer rides C's ACK.
async fn an_offering_replacement_completes(name: &str, strategy: RelayFirst18xStrategy) {
    let mut t = rerouting(name, strategy, BodyUpdate::Keep).await;
    let (carols, hers) = (sdp("carol", 7, 30000), sdp("alice", 2, 10010));
    t.dialled.respond(180, "Ringing").await;
    t.dialled.respond(200, "OK").with_sdp(&carols).await;
    let told = t.completes(&carols, &hers).await;
    assert_eq!(apart_from_origin(&told), apart_from_origin(&hers), "A's answer, in C's ACK");
}

#[tokio::test(start_paused = true)]
async fn an_offering_replacement_completes_under_drop_sdp() {
    let strategy = RelayFirst18xStrategy::DropSdp;
    an_offering_replacement_completes("reroute-masked-drop-sdp", strategy).await;
}

#[tokio::test(start_paused = true)]
async fn an_offering_replacement_completes_under_fake_prack() {
    let strategy = RelayFirst18xStrategy::FakePrack;
    an_offering_replacement_completes("reroute-masked-fake-prack", strategy).await;
}

/// C answers the route's offer in a reliable 183, then sends a bare 200 (RFC
/// 3262 §5): A is offered the session of the 183.
#[tokio::test(start_paused = true)]
async fn a_replacements_reliable_answer_is_offered_under_fake_prack() {
    let substitute = BodyUpdate::Replace(sdp("route", 5, 40000));
    let strategy = RelayFirst18xStrategy::FakePrack;
    let mut t = rerouting("reroute-masked-reliable-answer", strategy, substitute).await;
    let carols = sdp("carol", 7, 30000);
    t.dialled.respond(183, "Session Progress").reliable(1).with_sdp(&carols).await;
    t.carol.receive("PRACK").await.respond(200, "OK").await;
    t.dialled.respond(200, "OK").await;
    let told = t.completes(&carols, &sdp("alice", 2, 10010)).await;
    assert!(told.is_empty(), "C answered the route's offer: its ACK is bare");
}
