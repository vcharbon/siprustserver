//! The offer the transfer target makes to the offerless c-realign re-INVITE
//! (RFC 3725 §4.1, flow I). The re-INVITE states no `100rel`, so the target
//! offers in its 2xx, never in a reliable provisional the stack could answer
//! only by rejecting every stream (RFC 3262 §3). A 2xx making no offer
//! (RFC 3264 §5.1 has it make one) leaves nothing to offer the transferee:
//! the transfer rolls back, and she is never re-INVITEd offerless.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to_processing_refer;
use b2bua::decision::{default_call_refer, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities};
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's answer to the held offer opening its dialog: the stream stays rejected.
const CHARLIE_FIRST_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 8\r\na=inactive\r\n";
/// C's offer in its 2xx to the offerless c-realign re-INVITE.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// A call routed to bob with REFER processed locally; `reliable` advertises
/// `Supported: 100rel` on every INVITE that makes an offer toward the legs the
/// stack dials.
fn engine(bob_port: u16, reliable: bool) -> Arc<ScriptedDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to_processing_refer("127.0.0.1", bob_port);
                if reliable {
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
                NewCallResponse::Route(route)
            })
            .on_refer(default_call_refer)
            .build(),
    )
}

/// Alice calls bob, bob REFERs her to charlie at `charlie_port`, and charlie
/// answers the held INVITE; the referrer is told of it. Returns alice's
/// dialog.
async fn transfer_to(
    alice: &Agent,
    bob: &Agent,
    charlie: &Agent,
    b2bua: &B2buaSut,
    charlie_port: u16,
) -> Dialog {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{charlie_port}}}}}"#
    );
    bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{charlie_port}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await
        .expect(202)
        .await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    charlie.receive("INVITE").await.respond(200, "OK").with_sdp(CHARLIE_FIRST_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    alice_dialog
}

/// The audio port of the description `sdp`.
fn audio_port(sdp: &[u8]) -> Option<String> {
    String::from_utf8_lossy(sdp)
        .lines()
        .find_map(|l| l.strip_prefix("m=audio "))
        .and_then(|m| m.split(' ').next())
        .map(str::to_string)
}

/// The call advertises `100rel` toward the legs it dials: the offerless
/// c-realign states none, and no `Supported` line as it was the only tag, C
/// offers in its 2xx, and the ACK carries A's live audio.
#[tokio::test(start_paused = true)]
async fn the_offerless_c_realign_states_no_100rel_and_c_holds_a_live() {
    let h = Harness::with_transit_delay("refer-realign-target-offer-100rel", 1);
    let alice = h.agent("alice", "127.0.0.1:7741").await;
    let bob = h.agent("bob", "127.0.0.1:7742").await;
    let charlie = h.agent("charlie", "127.0.0.1:7744").await.transfer_target();
    let b2bua = B2buaSut::builder(engine(7742, true)).start(&h, "b2bua", "127.0.0.1:7743").await;
    let mut alice_dialog = transfer_to(&alice, &bob, &charlie, &b2bua, 7744).await;

    let mut c_realign = charlie.receive("INVITE").await;
    let reliable = c_realign
        .request()
        .raw(HeaderName::Supported)
        .any(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("100rel")));
    let states_supported = c_realign.request().raw(HeaderName::Supported).next().is_some();
    let mut told_c = Vec::new();
    if reliable {
        c_realign
            .respond(183, "Session Progress")
            .reliable(1)
            .with_sdp(CHARLIE_REALIGN_OFFER)
            .await;
        let mut prack = charlie.receive("PRACK").await;
        told_c.extend(audio_port(prack.request().body()));
        prack.respond(200, "OK").await;
    }
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = alice.receive("INVITE").await;
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN_ANSWER).await;
    alice.receive("ACK").await;
    let ack = charlie.receive("ACK").await;
    told_c.extend(audio_port(ack.request().body()));
    bob.receive("BYE").await.respond(200, "OK").await;

    let mut bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;

    assert_eq!(told_c, ["10004"], "C holds A's audio live, as she answered it");
    assert!(!reliable, "the offerless c-realign states no 100rel");
    assert!(!states_supported, "a Supported left naming nothing is stated on the c-realign");
}

/// C's 2xx to the offerless c-realign carries no description: C's ACK is
/// bare, A is sent no re-INVITE, and the rollback BYEs A, B and C.
#[tokio::test(start_paused = true)]
async fn a_c_realign_2xx_making_no_offer_rolls_the_transfer_back() {
    let h = Harness::with_transit_delay("refer-realign-target-offer-none", 1);
    let alice = h.agent("alice", "127.0.0.1:7751").await;
    let bob = h.agent("bob", "127.0.0.1:7752").await;
    let charlie = h.agent("charlie", "127.0.0.1:7754").await.transfer_target();
    let b2bua = B2buaSut::builder(engine(7752, false)).start(&h, "b2bua", "127.0.0.1:7753").await;
    transfer_to(&alice, &bob, &charlie, &b2bua, 7754).await;

    let mut c_realign = charlie.receive("INVITE").await;
    assert!(c_realign.request().body().is_empty(), "the c-realign re-INVITE carries no offer");
    c_realign.respond(200, "OK").await;
    let ack = charlie.receive("ACK").await;
    let ack_body = ack.request().body().len();
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;

    assert_eq!(ack_body, 0, "C's 2xx made no offer: its ACK answers none");
}
