//! The service's form hook (`B2buaConfig::sdp_form`): the stack asks it about
//! every in-dialog description it sends and re-serializes the ones it names
//! (`sip_message::canonical_form`).
//!
//! The test policy re-serializes a peer's description once the call has a
//! restatement. A↔B relays as written; B transfers A to C, and from the realign
//! on every peer description leaves in canonical form — the direction moved
//! after `a=ptime` or stated where the author wrote none — on both legs. A
//! version the far party never received restates the `o=` line alone (RFC 3264
//! §8) and is no such restatement.

use std::sync::Arc;

use b2bua::config::{SdpCrossing, SdpForm, SdpFormPolicy};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;

const CHARLIE_PORT: u16 = 5669;

/// The direction before `a=ptime`.
const ALICE_OFFER: &str = "v=0\r\no=alice 101 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\na=ptime:20\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 202 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\na=ptime:20\r\n";
const CHARLIE_HELD_ANSWER: &str = "v=0\r\no=charlie 303 1 IN IP4 127.0.0.3\r\ns=-\r\nc=IN IP4 127.0.0.3\r\nt=0 0\r\nm=audio 0 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=inactive\r\n";
/// No direction attribute.
const CHARLIE_ACTIVE: &str = "v=0\r\no=charlie 303 2 IN IP4 127.0.0.3\r\ns=-\r\nc=IN IP4 127.0.0.3\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n";
const ALICE_REALIGNED: &str = "v=0\r\no=alice 101 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\na=ptime:20\r\n";

#[derive(Debug)]
struct CanonicalOnceRestated;

impl SdpFormPolicy for CanonicalOnceRestated {
    fn form(&self, crossing: &SdpCrossing) -> SdpForm {
        if crossing.by_peer && crossing.call_restated {
            SdpForm::Canonical
        } else {
            SdpForm::AsWritten
        }
    }
}

fn x_api_allow_c() -> String {
    format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CHARLIE_PORT}}}}}"#
    )
}

/// `authored` after its `o=` line.
fn after_origin(authored: &str) -> String {
    authored.split_inclusive("\r\n").filter(|l| !l.starts_with("o=")).collect()
}

#[tokio::test]
async fn the_service_policy_forms_descriptions_after_the_calls_restatement() {
    let h = Harness::with_transit_delay("sdp-form-policy-transfer", 1);
    let alice = h.agent("alice", "127.0.0.1:5934").await;
    let bob = h.agent("bob", "127.0.0.1:5944").await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", 5944)
        .tune(|c| c.sdp_form = Arc::new(CanonicalOnceRestated))
        .start(&h, "b2bua", "127.0.0.1:5954")
        .await;

    // Before any restatement every description relays as written.
    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    assert_eq!(String::from_utf8_lossy(bob_uas.request().body()), ALICE_OFFER);
    bob_uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
    let ok = call.expect(200).await;
    assert_eq!(String::from_utf8_lossy(ok.body()), BOB_ANSWER);
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{CHARLIE_PORT}>"))
        .with_header("X-Api-Call", &x_api_allow_c())
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_HELD_ANSWER).await;
    charlie.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    assert!(c_realign.request().body().is_empty(), "the c-realign re-INVITE carries no offer");
    c_realign.respond(200, "OK").with_sdp(CHARLIE_ACTIVE).await;

    // The a-realign carries C's description with its direction stated.
    let mut a_realign = alice.receive("INVITE").await;
    assert_eq!(
        after_origin(&String::from_utf8_lossy(a_realign.request().body())),
        format!("{}a=sendrecv\r\n", after_origin(CHARLIE_ACTIVE)),
    );
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGNED).await;
    alice.receive("ACK").await;

    let ack = charlie.receive("ACK").await;
    assert_eq!(
        after_origin(&String::from_utf8_lossy(ack.request().body())),
        "v=0\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\na=sendrecv\r\n",
        "the ACK to C restates A's answer, its direction after a=ptime",
    );

    let mut alice_bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let _ = h.finish().await;
}

/// alice's offer at version 2 is refused 420 here and bob never sees it. Her
/// version 3 reaches him as her version 2, its `o=` line alone restated, and
/// his answer, a version he spent himself, reaches her byte for byte.
#[tokio::test(start_paused = true)]
async fn a_closed_version_gap_leaves_every_description_in_its_authors_form() {
    let s = B2buaScene::with_b2bua("sdp-form-policy-version-gap", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .tune(|c| c.sdp_form = Arc::new(CanonicalOnceRestated))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(ALICE_OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut refused = dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(ALICE_REALIGNED)
        .with_header("Require", "an-extension-unknown-here")
        .send()
        .await;
    refused.expect(420).await;

    let offer = ALICE_REALIGNED.replace("alice 101 2 ", "alice 101 3 ").replace("10004", "10006");
    let answer = BOB_ANSWER.replace("bob 202 1 ", "bob 202 2 ").replace("20000", "20002");
    let mut reoffer = dialog.request(InDialogMethod::Invite, Some(&offer)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let offered = String::from_utf8_lossy(at_bob.request().body()).into_owned();
    at_bob.respond(200, "OK").with_sdp(&answer).await;
    let answered = String::from_utf8_lossy(reoffer.expect(200).await.body()).into_owned();
    dialog.ack(None).await;
    s.bob.receive("ACK").await;

    s.hangup(&mut dialog).await;
    s.finish().await;
    assert_eq!(answered, answer, "his own version 2, byte for byte");
    assert_eq!(offered, offer.replace("alice 101 3 ", "alice 101 2 "), "her o= line alone");
}
