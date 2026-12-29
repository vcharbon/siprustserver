//! **The offerer's 2xx carries the answer she was not shown reliably.** An
//! answer in a reliable provisional is given, and the 2xx need not repeat it
//! (RFC 3262 §5, RFC 3261 §13.2.1). Where this stack offers `100rel` to the
//! answerer on its own behalf and the offerer offered none, it acknowledges
//! the provisional itself and shows it to her as an ordinary one, which
//! answers nothing (§3). So the 2xx that reaches her carries the answer the
//! answerer's 2xx leaves out:
//!
//! ```text
//!   alice                      stack                       bob
//!   INVITE(offer) ───────────▶ INVITE(offer, 100rel) ────▶
//!   ◀──────── 183(answer) ──── ◀─── 183(answer, reliable) ─
//!                              PRACK ────────────────────▶
//!   ◀──────── 200(answer) ──── ◀──────────────────── 200 ─
//! ```
//!
//! It is the description the plain 183 previewed, `o=` line included (RFC 3264
//! §8), in the initial INVITE's exchange and in a re-INVITE's from either
//! party. An offerer who acknowledged the answer herself holds it: her 2xx
//! stays as the answerer sent it.

use std::sync::Arc;

use b2bua::decision::test_adapter::{route_to, route_to_with_18x};
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, RelayFirst18xStrategy};
use scenario_harness::{Agent, ClientInvite, Dialog, ServerTxn, WaiverScope};
use sip_message::decompose_multipart;
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, MediaType, ParamValue, RSeq};
use sip_message::types::SipResponse;

/// `user`'s description number `version`: one audio stream on `port`.
pub(crate) fn sdp(user: &str, version: u32, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
    )
}

pub(crate) fn body_of(resp: &SipResponse) -> String {
    String::from_utf8_lossy(resp.body()).into_owned()
}

/// `route` declaring `Supported: 100rel` toward both parties: every INVITE
/// making an offer that this stack sends offers the extension.
fn offering_100rel(mut route: RouteDecision) -> NewCallResponse {
    let declared = || {
        Some(AdvertisedCapabilities {
            allow: None,
            supported: Some(vec!["100rel".to_string()]),
            accept: None,
        })
    };
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: declared(),
        toward_originated: declared(),
        by_kind: Vec::new(),
    });
    NewCallResponse::Route(route)
}

/// alice and bob either side of a B2BUA that declares `100rel` toward each,
/// masking the 18x under `mask` where one is named.
pub(crate) async fn scene(name: &str, mask: Option<RelayFirst18xStrategy>) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_req| {
            offering_100rel(match mask {
                Some(strategy) => route_to_with_18x("127.0.0.1", bob_port, strategy),
                None => route_to("127.0.0.1", bob_port),
            })
        });
        B2buaSut::builder(Arc::new(decision.build()))
    })
    .await
}

/// alice's INVITE offers and states no `100rel`; bob holds it.
pub(crate) async fn invited(s: &B2buaScene) -> (ClientInvite, ServerTxn) {
    let offer = sdp("alice", 1, 10000);
    let call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
    let uas = s.bob.receive("INVITE").await;
    (call, uas)
}

/// `answerer` answers the offer of `offered` in a reliable 183 numbered
/// `rseq`, which the stack acknowledges.
pub(crate) async fn answers_reliably(
    offered: &mut ServerTxn,
    answerer: &Agent,
    rseq: u32,
    answer: &str,
) {
    offered.respond(183, "Session Progress").reliable(rseq).with_sdp(answer).await;
    answerer.receive("PRACK").await.respond(200, "OK").await;
}

/// The provisional showing `answer` is an ordinary one.
fn assert_plain(shown: &SipResponse, answer: &str) {
    assert!(shown.header::<RSeq>().is_none(), "she offered no 100rel (RFC 3262 §3)");
    assert_eq!(body_of(shown), answer, "the answer previewed");
}

/// The established call of `s`, bob answering in his 200: her dialog and his.
pub(crate) async fn established(s: &B2buaScene) -> (Dialog, Dialog) {
    let (mut call, mut uas) = invited(s).await;
    uas.respond(200, "OK").with_sdp(&sdp("bob", 1, 20000)).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (dialog, uas.dialog())
}

/// The offerer on `from` re-INVITEs with `offer`, stating no `100rel`;
/// `answerer` answers `answer` in a reliable 183 and nothing in its 200. The
/// 200 the offerer is sent.
async fn reoffered(from: &mut Dialog, answerer: &Agent, offer: &str, answer: &str) -> SipResponse {
    let mut reinvite = from.send_request(InDialogMethod::Invite).with_sdp(offer).send().await;
    let mut at = answerer.receive("INVITE").await;
    answers_reliably(&mut at, answerer, 2, answer).await;
    let shown = reinvite.expect(183).await;
    assert_plain(&shown, answer);
    at.respond(200, "OK").await;
    let ok = reinvite.expect(200).await;
    from.ack_for(ok.cseq().seq(), None).await;
    answerer.receive("ACK").await;
    ok
}

#[tokio::test(start_paused = true)]
async fn a_bodiless_200_to_the_initial_invite_carries_the_answer_of_the_reliable_183() {
    let s = scene("reliable-answer-initial", None).await;
    let (mut call, mut uas) = invited(&s).await;
    let answer = sdp("bob", 1, 20000);
    answers_reliably(&mut uas, &s.bob, 1, &answer).await;
    let shown = call.expect(183).await;
    assert_plain(&shown, &answer);

    uas.respond(200, "OK").await;
    let ok = call.expect(200).await;
    assert_eq!(body_of(&ok), answer, "the answer, at the version the 183 showed");
    assert_eq!(ok.raw(HeaderName::ContentType).next(), Some("application/sdp"));
    assert_eq!(ok.to().tag(), shown.to().tag(), "one early dialog, confirmed");

    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_bodiless_200_to_the_callers_reinvite_carries_the_answer_of_the_reliable_183() {
    let s = scene("reliable-answer-reinvite", None).await;
    let (mut dialog, _bob_dialog) = established(&s).await;
    let (offer, answer) = (sdp("alice", 2, 10002), sdp("bob", 2, 20002));
    let ok = reoffered(&mut dialog, &s.bob, &offer, &answer).await;
    assert_eq!(body_of(&ok), answer, "the answer, at the version the 183 showed");
    s.hangup(&mut dialog).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_bodiless_200_to_the_callees_reinvite_carries_the_answer_of_the_reliable_183() {
    let s = scene("reliable-answer-callee-reinvite", None).await;
    let (mut dialog, mut bob_dialog) = established(&s).await;
    let (offer, answer) = (sdp("bob", 2, 20002), sdp("alice", 2, 10002));
    let ok = reoffered(&mut bob_dialog, &s.alice, &offer, &answer).await;
    assert_eq!(body_of(&ok), answer, "the answer, at the version the 183 showed");
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// Each INVITE's 200 carries the answer to that INVITE's offer, the earlier
/// one answered the same way on the same dialog.
#[tokio::test(start_paused = true)]
async fn each_200_carries_the_answer_to_its_own_invite() {
    let s = scene("reliable-answer-each-invite", None).await;
    let (mut call, mut uas) = invited(&s).await;
    let first = sdp("bob", 1, 20000);
    answers_reliably(&mut uas, &s.bob, 1, &first).await;
    call.expect(183).await;
    uas.respond(200, "OK").await;
    assert_eq!(body_of(&call.expect(200).await), first, "the answer to the first offer");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let (offer, second) = (sdp("alice", 2, 10002), sdp("bob", 2, 20002));
    let ok = reoffered(&mut dialog, &s.bob, &offer, &second).await;
    assert_eq!(body_of(&ok), second, "the answer to the second offer");
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// Two forks each answer reliably; the first to ring answers the call last
/// (RFC 3261 §12.1.2): her 200 carries that fork's own answer.
#[tokio::test(start_paused = true)]
async fn the_200_carries_the_answering_forks_answer() {
    let s = scene("reliable-answer-forks", None).await;
    let (mut call, mut uas) = invited(&s).await;
    let (one, two) = (sdp("bob", 1, 20000), sdp("fork", 1, 30000));
    let mut shown = Vec::new();
    for (tag, answer) in [("fork-one", &one), ("fork-two", &two)] {
        uas.respond(183, "Session Progress").with_to_tag(tag).reliable(1).with_sdp(answer).await;
        s.bob.receive("PRACK").await.respond(200, "OK").await;
        let previewed = call.expect(183).await;
        assert_plain(&previewed, answer);
        shown.push(previewed.to().tag().map(str::to_string));
    }

    uas.respond(200, "OK").with_to_tag("fork-one").await;
    let ok = call.expect(200).await;
    assert_eq!(body_of(&ok), one, "the winner's answer, not the last one heard");
    assert_eq!(ok.to().tag().map(str::to_string), shown[0], "in the winner's dialog");

    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// Under a mask she is shown a bare 180 and no answer at all: the 200 is the
/// first message to bring her one.
async fn a_masked_answer_reaches_her_in_the_200(name: &str, mask: RelayFirst18xStrategy) {
    let s = scene(name, Some(mask)).await;
    s.h.waive(
        WaiverScope::rule(
            "reliable-needs-client-opt-in",
            "bob answers reliably although the mask withheld 100rel from his INVITE: the \
             answer this stack then holds alone is the subject",
        )
        .on_party("bob"),
    );
    let (mut call, mut uas) = invited(&s).await;
    let answer = sdp("bob", 1, 20000);
    answers_reliably(&mut uas, &s.bob, 1, &answer).await;
    assert_eq!(body_of(&call.expect(180).await), "", "a bare 180");
    uas.respond(200, "OK").await;
    assert_eq!(body_of(&call.expect(200).await), answer, "the answer she was never shown");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_the_drop_sdp_mask_reaches_her_in_the_200() {
    let mask = RelayFirst18xStrategy::DropSdp;
    a_masked_answer_reaches_her_in_the_200("reliable-answer-drop-sdp", mask).await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_the_keep_sdp_mask_reaches_her_in_the_200() {
    let mask = RelayFirst18xStrategy::KeepSdp;
    a_masked_answer_reaches_her_in_the_200("reliable-answer-keep-sdp", mask).await;
}

/// A 200 whose body is no description keeps it, beside the answer it leaves
/// out (RFC 5621 §3.1).
#[tokio::test(start_paused = true)]
async fn a_200_carrying_another_body_keeps_it_beside_the_answer() {
    const DATA: &str = "application/vnd.example.data";
    let s = scene("reliable-answer-beside-a-body", None).await;
    let (mut call, mut uas) = invited(&s).await;
    let answer = sdp("bob", 1, 20000);
    answers_reliably(&mut uas, &s.bob, 1, &answer).await;
    call.expect(183).await;

    uas.respond(200, "OK")
        .with_header("Content-Disposition", "signal;handling=optional")
        .with_body(DATA, b"\x01\x00\xff".to_vec())
        .await;
    let ok = call.expect(200).await;
    assert_eq!(ok.sdp(), Some(answer.as_bytes()), "the answer");
    let framed = ok.header::<MediaType>().expect("a typed body").expect("a readable type");
    let boundary = framed.param("boundary").and_then(ParamValue::as_str).expect("a framed body");
    let parts = decompose_multipart(ok.body(), boundary).expect("a readable body");
    let data = parts.iter().find(|p| p.content_type() == DATA).expect("bob's own part");
    assert_eq!(ok.body()[data.offset..][..data.len], b"\x01\x00\xff"[..], "octet for octet");
    let disposition = ("Content-Disposition".into(), "signal;handling=optional".into());
    assert_eq!(data.headers(), [disposition], "described as bob described it");
    assert_eq!(ok.raw(HeaderName::ContentDisposition).next(), None, "of the part alone");

    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// alice offers `100rel` on her INVITE and acknowledges the answer herself:
/// bob's bodiless 200 reaches her as he sent it.
#[tokio::test(start_paused = true)]
async fn a_bodiless_200_to_the_initial_invite_stays_so_where_she_acknowledged_the_answer() {
    let s = scene("reliable-answer-initial-acknowledged", None).await;
    let offer = sdp("alice", 1, 10000);
    let invite = s.alice.invite(&s.bob).with_sdp(&offer).with_header("Supported", "100rel");
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let answer = sdp("bob", 1, 20000);
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&answer).await;
    let shown = call.expect(183).await;
    assert_eq!(body_of(&shown), answer, "the answer, reliably");
    let mut prack = call.try_prack(&shown).await.expect("a reliable 183");
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    uas.respond(200, "OK").await;
    assert_eq!(body_of(&call.expect(200).await), "", "she holds the answer");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// alice offers `100rel` on her re-INVITE alone. She acknowledges the answer
/// to it herself, so bob's bodiless 200 reaches her bodiless, and the answer
/// to her initial INVITE, shown her unreliably, is not given again.
#[tokio::test(start_paused = true)]
async fn a_bodiless_200_stays_so_where_she_acknowledged_the_answer() {
    let s = scene("reliable-answer-acknowledged", None).await;
    let (mut call, mut uas) = invited(&s).await;
    let first = sdp("bob", 1, 20000);
    answers_reliably(&mut uas, &s.bob, 1, &first).await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(&first).await;
    assert_eq!(body_of(&call.expect(200).await), first, "bob's own description");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let reoffer = dialog.send_request(InDialogMethod::Invite).with_header("Supported", "100rel");
    let mut reinvite = reoffer.with_sdp(&sdp("alice", 2, 10002)).send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let second = sdp("bob", 2, 20002);
    at_bob.respond(183, "Session Progress").reliable(2).with_sdp(&second).await;
    let shown = reinvite.expect(183).await;
    assert_eq!(body_of(&shown), second, "the answer, reliably");
    let rseq = shown.header::<RSeq>().expect("a reliable 183").expect("a readable RSeq").value();
    let cseq = shown.cseq().seq();
    let prack = dialog.send_request(InDialogMethod::Prack);
    let mut prack = prack.with_rack(&format!("{rseq} {cseq} INVITE")).send().await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    at_bob.respond(200, "OK").await;
    assert_eq!(body_of(&reinvite.expect(200).await), "", "she holds the answer");
    dialog.ack_for(cseq, None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}
