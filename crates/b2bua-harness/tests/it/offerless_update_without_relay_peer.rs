//! An UPDATE that carries no offer, with no peer dialog to relay it onto and
//! no request of this stack's pending on the sender's dialog, is answered 200
//! with this stack's Contact (RFC 3311 §5.2). 491 Request Pending names a
//! request of the UAS's own pending on the dialog (RFC 3261 §21.4.27), and
//! an offerless UPDATE crosses no offer: it is a target refresh (RFC 3311
//! §5.1), which the UAS answers.
//!
//! ```text
//!   alice              b2bua               carol      bob
//!     INVITE →           INVITE →
//!                    ←   180
//!     ← 180          ←   486 ; ACK →
//!                        INVITE (reroute) →            (Trying)
//!     UPDATE (no body) →
//!     ← 200 (Contact)                                  [nothing relayed]
//!                    ←   180, 200 ; ACK →
//! ```

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;
use sip_message::header::Contact;
use sip_message::SipResponse;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

/// `resp` carries one Contact, naming the B2BUA's own socket `b2bua`.
fn assert_stack_contact(resp: &SipResponse, b2bua: SocketAddr) {
    let contacts = resp.list::<Contact>().expect("readable Contact list");
    assert_eq!(contacts.len(), 1, "one Contact on the 200 to the UPDATE");
    let uri = contacts[0].uri();
    assert_eq!(
        (uri.host(), uri.port()),
        (b2bua.ip().to_string().as_str(), Some(b2bua.port())),
        "the Contact names this stack",
    );
}

/// The first callee rings and fails; the reroute's leg is still Trying, so
/// the caller's early dialog fronts no callee dialog. Her offerless UPDATE is
/// answered 200 with this stack's Contact, reaches neither callee, and the
/// reroute then answers.
#[tokio::test(start_paused = true)]
async fn an_offerless_update_during_a_pending_reroute_is_answered_200() {
    let h = Harness::new("b2bua-offerless-update-pending-reroute");
    let alice = h.agent("alice", "127.0.0.1:7381").await;
    let carol = h.agent("carol", "127.0.0.1:7382").await;
    let bob = h.agent("bob", "127.0.0.1:7383").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(|_| {
                let mut r = route_to("127.0.0.1", 7382);
                r.callback_context = Some("ctx-offerless-update".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_| CallTreatment::Route(route_to("127.0.0.1", 7383)))
            .build(),
    );
    let b2bua = B2buaSut::builder(decision).start(&h, "b2bua", "127.0.0.1:7384").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(180, "Ringing").await;
    let ringing = call.expect(180).await;
    let early_tag = ringing.to().tag().expect("the caller-facing early dialog").to_string();
    carol_uas.respond(486, "Busy Here").await;
    carol.receive("ACK").await;
    let mut bob_uas = bob.receive("INVITE").await;

    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&early_tag).send().await;
    let answered = update.expect(200).await;
    assert!(answered.body().is_empty(), "an offerless UPDATE draws no description");
    assert_stack_contact(&answered, b2bua.addr);
    assert!(bob.try_receive_tolerating("UPDATE", &[]).await.is_none(), "nothing relayed to bob");
    assert!(carol.try_receive_tolerating("UPDATE", &[]).await.is_none(), "nor to carol");

    bob_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    carol.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
