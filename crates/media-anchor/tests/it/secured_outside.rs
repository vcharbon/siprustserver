//! A session description outside any offer and answer, on a call one of whose
//! sides is secured: the terms a party states in a refusal (RFC 3261
//! §21.4.26), in the 200 to an OPTIONS (§11.2) or in a request that negotiates
//! nothing. They are its own hop's, keys and addresses included, so the other
//! party gets the message without them (ADR-0095).

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use b2bua_harness::stated_by_response;
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::{compose_multipart, MultipartPart, SipHeader};

use crate::forked::{answer, FORK_A, FORK_B};
use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    key, line, plain, secured_callee, secured_caller, securing, stated, under, Secured, GCM_128,
    GCM_256,
};

const WARNING: &str = "304 pbx.example \"Media type not available\"";

/// What `sdp`'s author may take, under a key of its own.
fn terms(sdp: &str) -> String {
    securing(sdp, &[line(1, GCM_128, &key(GCM_128, 0x90))])
}

/// The parties a call is secured toward, each in turn.
fn each_way() -> [(&'static str, MediaSecurity); 2] {
    [("callee", secured_callee()), ("caller", secured_caller())]
}

fn value_of(headers: &[SipHeader], name: HeaderName) -> Option<String> {
    let line = headers.iter().find(|line| name.matches(&line.name))?;
    Some(line.value.to_string())
}

/// Asserts that a message, `body` and `headers`, carries nothing and says it
/// does of nothing.
fn bodiless(what: &str, body: &[u8], headers: &[SipHeader]) {
    assert_eq!(String::from_utf8_lossy(body), "", "{what}");
    assert_eq!(value_of(headers, HeaderName::ContentType), None, "{what}");
    assert_eq!(value_of(headers, HeaderName::ContentDisposition), None, "{what}");
}

/// The description of `party`, secured where `side` says it is.
fn by(party: &str, side: &str, sdp: &str) -> String {
    let secured = (party == "alice") == (side == "caller");
    if secured {
        securing(sdp, &[line(1, GCM_256, &key(GCM_256, 0x10))])
    } else {
        sdp.to_string()
    }
}

/// Bob refuses the first INVITE 488 with the terms he would take, he or the
/// caller secured: she gets his 488 and its Warning, and none of them.
#[tokio::test(start_paused = true)]
async fn the_refusal_of_an_invite_reaches_the_caller_without_its_terms() {
    for (side, security) in each_way() {
        let secured = Secured::new(&format!("secured-terms-{side}"), security).await;
        let scene = &secured.anchored.scene;
        let invite = scene.alice.invite(&scene.bob).with_sdp(&by("alice", side, OFFER));
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        let refusal = uas.respond(488, "Not Acceptable Here").with_header("Warning", WARNING);
        let refusal = refusal.with_header("Content-Disposition", "session;handling=optional");
        refusal.with_sdp(&if side == "callee" { terms(ANSWER) } else { ANSWER.into() }).await;
        scene.bob.receive("ACK").await;
        let final_ = call.expect(488).await;
        assert_eq!(final_.reason(), "Not Acceptable Here", "{side}");
        assert_eq!(value_of(final_.headers(), HeaderName::Warning).as_deref(), Some(WARNING));
        bodiless(side, final_.body(), final_.headers());
        assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 0, "{side}");
        secured.finish().await;
    }
}

/// Inside the dialog, either party refuses a re-INVITE 488 with its terms,
/// and describes itself in the 200 to an OPTIONS and in an INFO: each message
/// crosses without them, and the call goes on to its BYE.
#[tokio::test(start_paused = true)]
async fn terms_stated_inside_the_dialog_stay_on_their_hop_and_the_call_goes_on() {
    for (side, security) in each_way() {
        let secured = Secured::new(&format!("secured-terms-inside-{side}"), security).await;
        let scene = &secured.anchored.scene;
        let invite = scene.alice.invite(&scene.bob).with_sdp(&by("alice", side, OFFER));
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(&by("bob", side, ANSWER)).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        let mut bobs = uas.dialog();
        scene.h.advance(HOP).await;
        let commands = secured.anchored.commands().len();

        let bobs_offer = ANSWER.replace("2808844564 IN", "2808844565 IN");
        for asker in ["alice", "bob"] {
            let (asks, asked, offer) = match asker {
                "alice" => (&mut dialog, &scene.bob, by("alice", side, REOFFER)),
                _ => (&mut bobs, &scene.alice, by("bob", side, &bobs_offer)),
            };
            let own = if asker == "alice" { terms(&bobs_offer) } else { terms(REOFFER) };
            let what = |which: &str| format!("{side} secured, {asker} asks: {which}");

            let mut reinvite = asks.reinvite(Some(&offer)).await;
            let mut refusing = asked.receive("INVITE").await;
            refusing.respond(488, "Not Acceptable Here").with_sdp(&own).await;
            asked.receive("ACK").await;
            let final_ = reinvite.expect(488).await;
            bodiless(&what("the 488"), final_.body(), final_.headers());

            let mut options = asks.request(InDialogMethod::Options, None).await;
            asked.receive("OPTIONS").await.respond(200, "OK").with_sdp(&own).await;
            let final_ = options.expect(200).await;
            bodiless(&what("the OPTIONS's 200"), final_.body(), final_.headers());

            let mut info = asks.request(InDialogMethod::Info, Some(&terms(&offer_of(asker)))).await;
            let mut told = asked.receive("INFO").await;
            bodiless(&what("the INFO"), told.request().body(), told.request().headers());
            told.respond(200, "OK").await;
            info.expect(200).await;
        }
        scene.h.advance(HOP).await;
        assert_eq!(secured.anchored.commands().len(), commands, "the relay is told nothing");
        assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 0, "{side}");
        scene.hangup(&mut dialog).await;
        secured.finish().await;
    }
}

fn offer_of(party: &str) -> String {
    if party == "alice" {
        OFFER.to_string()
    } else {
        ANSWER.to_string()
    }
}

/// A refusal that frames its terms beside another part keeps that part, on
/// its own, described as it was.
#[tokio::test(start_paused = true)]
async fn what_a_refusal_frames_beside_its_terms_crosses() {
    let secured = Secured::new("secured-terms-framed", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let parts = [
        MultipartPart::new("application/sdp", terms(ANSWER).into_bytes()),
        MultipartPart::new("application/vnd.example.indata", vec![0x77, 0x15]),
    ];
    let framed = compose_multipart("multipart/mixed", &parts).unwrap();
    let refusal = uas.respond(488, "Not Acceptable Here");
    refusal.with_body(&framed.content_type, framed.body).await;
    scene.bob.receive("ACK").await;
    let final_ = call.expect(488).await;
    assert_eq!(final_.body().as_ref(), [0x77, 0x15]);
    let typed = value_of(final_.headers(), HeaderName::ContentType);
    assert_eq!(typed.as_deref(), Some("application/vnd.example.indata"));
    secured.finish().await;
}

/// Both sides plain: a refusal's terms cross as they were written, but for a
/// key, which no message relays, and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_plain_partys_terms_cross_without_their_key() {
    let plain_both = MediaSecurity { caller: plain_side(), callee: plain_side() };
    let secured = Secured::new("plain-terms", plain_both).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    for keyed in [false, true] {
        let line = line(1, GCM_256, &key(GCM_256, 0x60));
        let own = if keyed { format!("{ANSWER}{line}\r\n") } else { ANSWER.to_string() };
        let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
        let mut refusing = scene.bob.receive("INVITE").await;
        refusing.respond(488, "Not Acceptable Here").with_sdp(&own).await;
        scene.bob.receive("ACK").await;
        let final_ = reinvite.expect(488).await;
        assert_eq!(String::from_utf8_lossy(final_.body()), ANSWER, "keyed: {keyed}");
    }
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

fn plain_side() -> b2bua::anchor::SideSecurity {
    b2bua::anchor::SideSecurity::Plain
}

/// Fork `tag`'s reliable 183 numbered `rseq`, PRACKed; the tag of its dialog
/// as the caller holds it.
async fn rings(
    secured: &Secured,
    (call, uas): (&mut ClientInvite, &mut ServerTxn),
    (tag, rseq): (&str, u32),
    sdp: &str,
) -> String {
    uas.respond(183, "Session Progress").with_to_tag(tag).reliable(rseq).with_sdp(sdp).await;
    let shown = call.expect(183).await;
    let rseq = stated_by_response(&shown, "RSeq").expect("the caller offered 100rel");
    let rack = format!("{rseq} {} INVITE", call.invite_cseq());
    let her_tag = shown.to().tag().expect("a tag").to_string();
    let prack = call.send_request(InDialogMethod::Prack).with_to_tag(&her_tag);
    let mut prack = prack.with_rack(&rack).send().await;
    secured.anchored.scene.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    secured.anchored.scene.h.advance(HOP).await;
    her_tag
}

/// The caller offers in an UPDATE to a fork of a secured callee; another fork
/// answers the call, and then the first answers her UPDATE under a key of
/// its own: she gets that answer on the relay, in the clear, and the relay
/// hears nothing of it.
#[tokio::test(start_paused = true)]
async fn the_answer_of_a_fork_dropped_since_crosses_on_the_relay_without_its_key() {
    let secured = Secured::new("secured-terms-retired", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER).with_header("Supported", "100rel");
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let by_fork = |tag: &str, at: &str, from: u8| {
        securing(&answer(tag, at), &[line(1, GCM_256, &key(GCM_256, from))])
    };
    let (first, second) = (by_fork("fork-a", FORK_A, 0x10), by_fork("fork-b", FORK_B, 0x60));
    rings(&secured, (&mut call, &mut uas), ("fork-a", 1), &first).await;
    let shown = rings(&secured, (&mut call, &mut uas), ("fork-b", 2), &second).await;

    let update = call.send_request(InDialogMethod::Update).with_to_tag(&shown);
    let mut update = update.with_sdp(REOFFER).send().await;
    let mut at_fork = scene.bob.receive("UPDATE").await;
    let ours = secured.port.granted(AnchorSideId::Callee);
    let alone = under(&[line(1, GCM_256, &ours[0])]);
    assert_eq!(stated(at_fork.request().body()), alone);
    uas.respond(200, "OK").with_to_tag("fork-a").with_sdp(&first).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let commands = secured.anchored.commands().len();

    at_fork.respond(200, "OK").with_sdp(&second).await;
    let answered = update.expect(200).await;
    assert_eq!(stated(answered.body()), plain());
    let text = String::from_utf8_lossy(answered.body()).into_owned();
    assert!(text.contains("c=IN IP4 203.0.113.1\r\n"), "{text}");
    scene.h.advance(HOP).await;
    assert_eq!(secured.anchored.commands().len(), commands, "the relay is told nothing");
    assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 0);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}
