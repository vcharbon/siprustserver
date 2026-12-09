//! An INVITE provisional describing an older version of the session than the
//! caller's dialog already carries. UDP reorders: bob's 180 repeating his
//! answer (version 1) is held in the network past his early UPDATE offering
//! version 2, which the caller answers. Relayed as it came, the 180 would put
//! version 1 on the caller's dialog after version 2 (RFC 3264 §8, RFC 4566
//! §5.2). The caller already holds an answer (RFC 3261 §13.2.1, RFC 3262 §5),
//! so the 180 reaches her without that description, reliable or not: it still
//! rings.
//!
//! ```text
//!   INVITE(offer v1) → 183(100rel, answer v1) → PRACK → 200(PRACK)
//!   bob: 180(answer v1)            held in the network
//!   bob: UPDATE(offer v2) → alice → 200(UPDATE, answer v2) → bob
//!   the 180 lands                  → alice: 180, no description
//!   200(INVITE) → ACK → BYE → 200
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{
    Agent, ClientInvite, Harness, ServerTxn, WaiverScope, SIMULATED_TRANSIT_DELAY_MS,
};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::{compose_multipart, sniff, MultipartPart, SipResponse};
use sip_net_testkit::SendDelay;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 7 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\n";
const BOB_REOFFER: &str = "v=0\r\no=bob 7 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendonly\r\n";
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=recvonly\r\n";

const BOB_OTHER_SESSION: &str = "v=0\r\no=bob 9 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendonly\r\n";
const SIGNAL_CT: &str = "application/vnd.example.signal";
const SIGNAL: &[u8] = b"\x01\x02signal\x00\x03";

const ALICE: &str = "127.0.0.1:6411";
const BOB_PORT: u16 = 6412;
const B2BUA: &str = "127.0.0.1:6413";

/// How long the network holds bob's 180: past the UPDATE exchange he starts
/// after it, which takes four transits.
const HELD: Duration = Duration::from_secs(1);

fn bob_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], BOB_PORT))
}

/// The network holds every 180 bob sends back [`HELD`].
fn hold_bobs_180() -> SendDelay {
    Arc::new(|src, _dst, raw| {
        (src == bob_addr() && sniff::resp_status(raw) == Some(180)).then_some(HELD)
    })
}

/// alice, bob and the B2BUA routing to bob, over `h`; alice's INVITE offering
/// 100rel is answered by bob's reliable 183, which she PRACKs.
struct Scene {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b2bua: B2buaSut,
    call: ClientInvite,
    uas: ServerTxn,
}

impl Scene {
    async fn answered_reliably(h: Harness) -> Scene {
        let alice = h.agent("alice", ALICE).await;
        let bob = h.agent("bob", &bob_addr().to_string()).await;
        let b2bua = B2buaSut::route_all_to("127.0.0.1", BOB_PORT).start(&h, "b2bua", B2BUA).await;
        let mut call = alice
            .invite(&bob)
            .with_sdp(OFFER)
            .with_header("Supported", "100rel")
            .through(b2bua.addr)
            .send()
            .await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
        let p183 = call.expect(183).await;
        let mut prack = call.try_prack(&p183).await.expect("the 183 is reliable");
        bob.receive("PRACK").await.respond(200, "OK").await;
        prack.expect(200).await;
        Scene { h, alice, bob, b2bua, call, uas }
    }

    /// bob's early UPDATE offering [`BOB_REOFFER`], relayed to alice, who
    /// answers it; bob holds her answer when this returns.
    async fn bob_reoffers(&mut self) {
        let mut update = self.uas.dialog().request(InDialogMethod::Update, Some(BOB_REOFFER)).await;
        let mut at_alice = self.alice.receive("UPDATE").await;
        assert_eq!(at_alice.request().sdp(), Some(BOB_REOFFER.as_bytes()), "the offer as written");
        at_alice.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
        update.expect(200).await;
    }

    /// bob answers the INVITE, alice ACKs and hangs up, and the call is gone.
    async fn answer_and_hang_up(mut self) {
        self.uas.respond(200, "OK").await;
        self.call.expect(200).await;
        let mut dialog = self.call.ack().await;
        self.bob.receive("ACK").await;
        let mut bye = dialog.bye().await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        self.h.finish().await;
    }
}

/// Whether `resp` carries a body or states one.
fn states_a_body(resp: &SipResponse) -> bool {
    !resp.body().is_empty() || resp.raw(HeaderName::ContentType).next().is_some()
}

/// bob's 180 repeating his answer lands after his UPDATE exchange moved the
/// session to version 2: alice is rung without a description, and every
/// description on her dialog continues the version before it.
#[tokio::test(start_paused = true)]
async fn a_provisional_overtaken_by_an_early_reoffer_rings_without_its_description() {
    let h = Harness::with_transit_delay_and_send_delay(
        "late-unreliable-provisional-description",
        SIMULATED_TRANSIT_DELAY_MS,
        hold_bobs_180(),
    );
    let mut s = Scene::answered_reliably(h).await;
    s.uas.respond(180, "Ringing").with_sdp(ANSWER).await;
    s.bob_reoffers().await;
    s.h.advance(HELD).await;

    let ringing = s.call.expect(180).await;
    s.answer_and_hang_up().await;
    assert!(!states_a_body(&ringing), "the superseded description stays off alice's dialog");
}

/// bob's reliable 180 repeating his answer lands after his UPDATE exchange
/// moved the session to version 2: alice is rung without a description, still
/// PRACKs the 180, and every description on her dialog continues the version
/// before it (RFC 3262 §5: a reliable provisional after the answer need carry
/// none).
#[tokio::test(start_paused = true)]
async fn a_reliable_provisional_overtaken_by_an_early_reoffer_rings_without_its_description() {
    let h = Harness::with_transit_delay_and_send_delay(
        "late-reliable-provisional-description",
        SIMULATED_TRANSIT_DELAY_MS,
        hold_bobs_180(),
    );
    let mut s = Scene::answered_reliably(h).await;
    s.uas.respond(180, "Ringing").reliable(2).with_sdp(ANSWER).await;
    s.bob_reoffers().await;
    s.h.advance(HELD).await;

    let ringing = s.call.expect(180).await;
    let mut prack = s.call.try_prack(&ringing).await.expect("the 180 is still reliable");
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    s.answer_and_hang_up().await;
    assert!(!states_a_body(&ringing), "the superseded description stays off alice's dialog");
}

/// The part bob's 180 carries beside his answer: signalling data the session
/// description does not touch.
fn signal_part() -> MultipartPart {
    MultipartPart::new(SIGNAL_CT, SIGNAL.to_vec())
        .with_header("Content-Disposition", "signal;handling=optional")
}

/// bob's 180 framing his answer (version 1) beside [`signal_part`] lands after
/// his UPDATE exchange moved the session to version 2: alice receives the
/// signal part alone, as the whole body with its own disposition (RFC 2045
/// §2.4), and no description.
#[tokio::test(start_paused = true)]
async fn a_provisional_overtaken_by_an_early_reoffer_keeps_its_other_parts() {
    let h = Harness::with_transit_delay_and_send_delay(
        "late-multipart-provisional-description",
        SIMULATED_TRANSIT_DELAY_MS,
        hold_bobs_180(),
    );
    let mut s = Scene::answered_reliably(h).await;
    let framed = compose_multipart(
        "multipart/mixed",
        &[MultipartPart::new("application/sdp", ANSWER.as_bytes().to_vec()), signal_part()],
    )
    .expect("the 180's body frames");
    s.uas
        .respond(180, "Ringing")
        .with_header("MIME-Version", "1.0")
        .with_body(&framed.content_type, framed.body)
        .await;
    s.bob_reoffers().await;
    s.h.advance(HELD).await;

    let ringing = s.call.expect(180).await;
    s.answer_and_hang_up().await;
    assert_eq!(ringing.sdp(), None, "the superseded description stays off alice's dialog");
    assert_eq!(lines(&ringing, HeaderName::ContentType), [SIGNAL_CT]);
    assert_eq!(lines(&ringing, HeaderName::ContentDisposition), ["signal;handling=optional"]);
    assert_eq!(ringing.body(), SIGNAL, "the signal part byte-exact");
}

/// Every `name` line `resp` states, in order.
fn lines(resp: &SipResponse, name: HeaderName) -> Vec<String> {
    resp.raw(name).map(str::to_string).collect()
}

/// bob's 180 after his UPDATE exchange describes another session (sess-id 9)
/// at version 1, below the version 2 alice holds: no older version of HER
/// session, so it reaches her with its description, restated as the next
/// version of the session her dialog carries (RFC 3264 §8).
#[tokio::test(start_paused = true)]
async fn a_provisional_describing_another_session_keeps_its_description() {
    let h = Harness::with_transit_delay(
        "provisional-description-of-another-session",
        SIMULATED_TRANSIT_DELAY_MS,
    );
    h.waive(
        WaiverScope::rule(
            "sdp-origin-continuity",
            "bob deliberately moves to another session id: what alice receives of it is what \
             this test asserts",
        )
        .on_party("bob"),
    );
    let mut s = Scene::answered_reliably(h).await;
    s.bob_reoffers().await;
    s.uas.respond(180, "Ringing").with_sdp(BOB_OTHER_SESSION).await;

    let ringing = s.call.expect(180).await;
    s.answer_and_hang_up().await;
    let restated = BOB_OTHER_SESSION.replace("o=bob 9 1 ", "o=bob 7 3 ");
    assert_eq!(ringing.sdp(), Some(restated.as_bytes()), "restated under alice's session");
}

/// bob's 180 repeating his answer lands before his UPDATE: alice holds
/// version 1 then, and the 180 reaches her with it.
#[tokio::test(start_paused = true)]
async fn a_provisional_in_order_keeps_its_description() {
    let h = Harness::with_transit_delay(
        "unreliable-provisional-description-in-order",
        SIMULATED_TRANSIT_DELAY_MS,
    );
    let mut s = Scene::answered_reliably(h).await;
    s.uas.respond(180, "Ringing").with_sdp(ANSWER).await;
    let ringing = s.call.expect(180).await;
    assert_eq!(ringing.sdp(), Some(ANSWER.as_bytes()), "the 180 as bob wrote it");
    s.bob_reoffers().await;
    s.answer_and_hang_up().await;
}
