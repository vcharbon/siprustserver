//! **A destination dialled once the caller A holds the final to her INVITE is
//! offered no `100rel`, whoever stated it.** Her INVITE transaction is over, so
//! no provisional of the destination's is shown to her and none is invited
//! reliably (RFC 3262 §3): the destination C rings unreliably, which leaves it
//! no offer to make before its 2xx (RFC 3311 §5.1).
//!
//! ```text
//!   A ── INVITE(offer, 100rel) ──► B    200, ACK
//!   the stack ── INVITE(offer) ──► C    183(answer) unreliable, 200(answer)
//! ```
//!
//! C is a transfer's target, or the replacement a release reroute dials with an
//! offer of the route's own.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{route_to, route_to_processing_refer, route_to_with_18x};
use b2bua::decision::{
    default_call_refer, BodyUpdate, CallReleaseResponse, NewCallResponse, ReleaseOutcome,
    ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, RelayFirst18xStrategy};
use call::ReleaseEventKind;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::common::transfer::transferee_answers;

/// The maximum duration of the A-B call a release reroute ends.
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

/// Who states `100rel` for the call.
#[derive(Clone, Copy, PartialEq)]
enum Stated {
    /// A, in the `Supported` of her INVITE.
    Supported,
    /// A, in the `Supported` and the `Require` of her INVITE.
    Required,
    /// The decision, in the set it declares toward the legs the stack dials.
    Declared,
}

impl Stated {
    /// The lines of A's INVITE naming it.
    fn headers(self) -> &'static [&'static str] {
        match self {
            Stated::Supported => &["Supported"],
            Stated::Required => &["Supported", "Require"],
            Stated::Declared => &[],
        }
    }

    fn declaration(self) -> Option<AdvertiseCapabilitiesFeature> {
        (self == Stated::Declared).then(|| AdvertiseCapabilitiesFeature {
            toward_originator: None,
            toward_originated: Some(AdvertisedCapabilities {
                allow: None,
                supported: Some(vec!["100rel".to_string()]),
                accept: None,
            }),
            by_kind: Vec::new(),
        })
    }
}

/// `invite` names `100rel` in its `Supported` or its `Require`.
fn names_100rel(invite: &ServerTxn) -> bool {
    [HeaderName::Supported, HeaderName::Require].into_iter().any(|name| {
        let mut lines = invite.request().raw(name);
        lines.any(|l| l.split(',').any(|tag| tag.trim().eq_ignore_ascii_case("100rel")))
    })
}

/// C's INVITE makes an offer and names no `100rel`; C rings in an unreliable
/// 183 stating its answer `carols`, and answers.
async fn rings_unreliably_and_answers(dialled: &mut ServerTxn, carols: &str) {
    assert!(!dialled.request().body().is_empty(), "the INVITE to C makes an offer");
    assert!(!names_100rel(dialled), "C is offered 100rel past the caller's final");
    dialled.respond(183, "Session Progress").with_sdp(carols).await;
    dialled.respond(200, "OK").with_sdp(carols).await;
}

/// A hangs up on C, the call reaps with one CDR, and she was shown no
/// provisional past her answer.
async fn ends(h: Harness, b2bua: B2buaSut, alice: &Agent, mut hers: Dialog, carol: &Agent) {
    let mut bye = hers.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let lines: Vec<String> = alice.wire_view().iter().map(|e| e.start_line()).collect();
    let answered = lines.iter().position(|l| l.starts_with("SIP/2.0 200")).expect("her 200");
    let stray: Vec<&String> =
        lines[answered..].iter().filter(|l| l.starts_with("SIP/2.0 1")).collect();
    assert!(stray.is_empty(), "the answered caller is shown a provisional: {stray:?}");
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR");
    let _ = h.finish().await;
}

/// B, answered on a call naming `100rel` as `stated`, REFERs A to C.
async fn a_transfer_target_rings_unreliably(name: &str, stated: Stated) {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await.transfer_target();
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut route = route_to_processing_refer(&b.ip().to_string(), b.port());
            route.features.advertise_capabilities = stated.declaration();
            NewCallResponse::Route(route)
        })
        .on_refer(default_call_refer)
        .build();
    let b2bua =
        B2buaSut::builder(Arc::new(decision)).start(&h, "b2bua", &h.next_addr().to_string()).await;

    let mut invite = alice.invite(&bob).with_sdp(&sdp("alice", 1, 10000));
    for header in stated.headers() {
        invite = invite.with_header(header, "100rel");
    }
    let mut call = invite.through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert!(names_100rel(&uas), "B is dialled while A's INVITE awaits its final");
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, 20000)).await;
    call.expect(200).await;
    let hers = call.ack().await;
    bob.receive("ACK").await;

    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
        c.ip(),
        c.port()
    );
    let mut his = uas.dialog();
    let mut refer = his
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:carol@{c}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut dialled = carol.receive("INVITE").await;
    rings_unreliably_and_answers(&mut dialled, &sdp("carol", 6, 30000)).await;
    carol.receive("ACK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut c_realign = carol.receive("INVITE").await;
    c_realign.respond(200, "OK").with_sdp(&sdp("carol", 7, 30000)).await;
    let mut a_realign = alice.receive("INVITE").await;
    transferee_answers(&mut a_realign, &alice, &carol, &sdp("alice", 2, 10010)).await;
    bob.receive("BYE").await.respond(200, "OK").await;
    ends(h, b2bua, &alice, hers, &carol).await;
}

#[tokio::test(start_paused = true)]
async fn a_transfer_target_is_offered_no_100rel_the_caller_supports() {
    let name = "transfer-target-100rel-supported";
    a_transfer_target_rings_unreliably(name, Stated::Supported).await;
}

#[tokio::test(start_paused = true)]
async fn a_transfer_target_is_asked_for_no_100rel_the_caller_requires() {
    let name = "transfer-target-100rel-required";
    a_transfer_target_rings_unreliably(name, Stated::Required).await;
}

#[tokio::test(start_paused = true)]
async fn a_transfer_target_is_offered_no_100rel_the_face_declares() {
    let name = "transfer-target-100rel-declared";
    a_transfer_target_rings_unreliably(name, Stated::Declared).await;
}

/// A, supporting `100rel`, is answered by the 200 that promotes B's early
/// media; he answers, and the maximum duration reroutes her to C under an offer
/// of the route's own.
#[tokio::test(start_paused = true)]
async fn a_replacement_of_a_promoted_call_is_offered_no_100rel() {
    let h = Harness::with_transit_delay("reroute-of-a-promoted-call-100rel", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let carol = h.agent_auto("carol").await;
    let (b, c) = (bob.addr(), carol.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let strategy = RelayFirst18xStrategy::PromotePemTo200;
            let mut route = route_to_with_18x(&b.ip().to_string(), b.port(), strategy);
            route.features.platform.max_duration_ms = CAP.as_millis() as i64;
            route.callback_context = Some("ctx-release".into());
            route.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(route)
        })
        .on_release(move |_req| {
            let mut route = route_to(&c.ip().to_string(), c.port());
            route.update_body = BodyUpdate::Replace(sdp("route", 5, 40000));
            ReleaseOutcome::Respond(CallReleaseResponse::Route(route))
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|config| config.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let invite = alice.invite(&bob).with_sdp(&sdp("alice", 1, 10000));
    let mut call = invite.with_header("Supported", "100rel").through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    let early = uas.respond(183, "Session Progress").with_header("P-Early-Media", "sendrecv");
    early.with_sdp(&sdp("bob", 1, 20000)).await;
    call.expect(200).await;
    let hers = call.ack().await;
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, 20000)).await;
    bob.receive("ACK").await;

    h.advance(PAST_THE_CAP).await;
    let mut dialled = carol.receive("INVITE").await;
    rings_unreliably_and_answers(&mut dialled, &sdp("carol", 7, 30000)).await;
    carol.receive("ACK").await;
    let mut realign = alice.receive("INVITE").await;
    realign.respond(200, "OK").with_sdp(&sdp("alice", 2, 10010)).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    ends(h, b2bua, &alice, hers, &carol).await;
}
