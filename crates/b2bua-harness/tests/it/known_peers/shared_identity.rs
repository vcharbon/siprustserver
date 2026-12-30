//! Two authenticated peers under one Call-ID and one tag: what one writes under the
//! identity of the other's dialog, or in another call's name, changes nothing of it.

use super::forged::{asked, to_mallory_or_to_bob, MALLORYS};
use super::*;
use tokio::io::AsyncReadExt;

fn first_line(message: &str) -> &str {
    message.lines().next().unwrap_or_default()
}

/// The `callRef` the node marks `uri` with, as it is written.
fn call_ref(uri: &str) -> &str {
    let param = uri.split(';').find_map(|param| param.strip_prefix("callRef="));
    param.unwrap_or_else(|| panic!("no callRef in {uri}"))
}

/// Mallory calls herself under Alice's Call-ID, and answers as the callee under the tag
/// of Bob's dialog: `own`, her INVITE, stays unanswered.
async fn mallory_takes_the_tag(s: &mut Scene, tag: &str) {
    s.mallory.write(&own(invite("up", MALLORYS, "px"))).await;
    let dialled = asked(&mut s.mallory, "INVITE").await;
    let to = header(&dialled, "To");
    let ringing = ok_to(&dialled).replace("200 OK", "180 Ringing");
    let named = format!("To: {to};tag={tag}\r\nContact: <sip:m@{MALLORY};transport=tcp>");
    let ringing = ringing.replace(&format!("To: {to}"), &named);
    s.mallory.write(&ringing).await;
    s.h.advance(Duration::from_millis(100)).await;
}

/// `sent` under a From tag of Mallory's own.
fn own(sent: Sent<'_>) -> String {
    sent.text().replace("tag=up", "tag=mal")
}

/// Her call nobody answers ends at the node's setup bound.
async fn mallory_gives_up(s: &mut Scene, text: impl Fn(Sent<'_>) -> String) {
    s.h.advance(Duration::from_secs(150)).await;
    let heard = s.mallory.heard().await;
    let refused = heard.iter().find(|m| header(m, "CSeq").ends_with("INVITE") && !is_dialled(m));
    let to = header(refused.expect("refused"), "To");
    let ack = Sent { method: "ACK", to: &to, ..invite("up", MALLORYS, "px") };
    s.mallory.write(&text(ack)).await;
    if let Some(cancel) = heard.iter().find(|m| m.starts_with("CANCEL ")) {
        let to = header(cancel, "To");
        let ok = ok_to(cancel).replace(&format!("To: {to}"), &format!("To: {to};tag=ok"));
        s.mallory.write(&ok).await;
    }
    s.h.advance(Duration::from_secs(150)).await;
}

fn is_dialled(message: &str) -> bool {
    !message.starts_with("SIP/2.0 ")
}

/// The callee's CANCEL of its own re-INVITE reaches the caller, whoever else holds a
/// dialog under its Call-ID and tag.
#[tokio::test(start_paused = true)]
async fn a_dialog_of_another_peer_under_the_callees_tag_hides_nothing_of_it() {
    let mut s = Scene::with("shared-identity-callee", to_mallory_or_to_bob(), |_| {}).await;
    let (hers, mut his) = s.established().await;
    s.reached_where_connected();
    let why = "her leg opens a dialog of its own under the Call-ID of the callee's";
    s.h.waive(WaiverScope::rule("in-dialog-to-tag", why).on_party("b2bua"));
    let tag = his.local_tag().to_string();
    let mut reinvite = his.reinvite(Some(ANSWER_SDP)).await;
    let asked_her = asked(&mut s.alice, "INVITE").await;
    s.alice.write(&ok_to(&asked_her).replace("200 OK", "180 Ringing")).await;
    reinvite.expect(180).await;
    mallory_takes_the_tag(&mut s, &tag).await;

    reinvite.cancel().await.expect(200).await;
    let cancel = asked(&mut s.alice, "CANCEL").await;
    s.alice.write(&ok_to(&cancel)).await;
    s.alice.write(&ok_to(&asked_her).replace("200 OK", "487 Request Terminated")).await;
    asked(&mut s.alice, "ACK").await;
    reinvite.expect(487).await;
    s.hangs_up(&hers).await;
    mallory_gives_up(&mut s, own).await;
    s.finish().await;
}

/// Two callers under one Call-ID and From tag are in two calls: each rings, is
/// cancelled and is answered alone, and what marks a call on the wire names no peer.
#[tokio::test(start_paused = true)]
async fn two_callers_under_one_identity_are_in_two_calls() {
    let mut s = Scene::with("shared-identity-callers", to_mallory_or_to_bob(), |_| {}).await;
    s.mallory_breaks(&["cseq-in-dialog-order"]);
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    s.mallory.send(invite("up", SOMEONE, "m1")).await;
    let mut its = s.bob.receive("INVITE").await;
    let marked = |request: &sip_message::SipRequest| {
        let contact = request.raw_text(HeaderName::Contact).next().expect("stated").to_string();
        call_ref(&contact).to_string()
    };
    let (theirs, hers) = (marked(its.request()), marked(ringing.request()));
    assert_ne!(theirs, hers);
    for mark in [&theirs, &hers] {
        assert!(!mark.contains("box"), "{mark}");
    }
    its.respond(180, "Ringing").await;
    s.mallory.answered(180, "INVITE").await;
    s.mallory.send(Sent { method: "CANCEL", ..invite("up", SOMEONE, "m1") }).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    its.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    let heard = s.mallory.heard().await;
    let ended = heard.iter().find(|m| m.starts_with("SIP/2.0 487 ")).expect("ended");
    let to = header(ended, "To");
    s.mallory.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "m1") }).await;
    assert_eq!(s.alice.heard().await, Vec::<String>::new(), "her INVITE goes on");

    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let (target, to) = target_and_to(&s.alice.answered(200, "INVITE").await);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// A zone tells no identity apart: whoever of another calls under the Call-ID and tag of
/// her call, be it a copy of her INVITE, is refused, and her call goes on.
#[tokio::test(start_paused = true)]
async fn a_caller_of_another_zone_under_her_identity_is_refused() {
    let mut s = Scene::told(Told::ByZone, "shared-identity-zones").await;
    s.mallory_breaks(&["cseq-in-dialog-order"]);
    let why = "one of its calls copies hers, branch and all, and is refused under it";
    s.h.waive(WaiverScope::rule("single-final-per-server-txn", why).on_party("b2bua"));
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    s.alice.answered(180, "INVITE").await;
    for branch in ["1", "m1"] {
        s.mallory.send(invite("up", SOMEONE, branch)).await;
        let to = header(&s.mallory.answered(500, "INVITE").await, "To");
        s.mallory.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, branch) }).await;
    }
    assert_eq!(s.alice.heard().await, Vec::<String>::new());
    assert!(s.bob.take_queued().await.is_none(), "nobody else rings him");
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let (target, to) = target_and_to(&s.alice.answered(200, "INVITE").await);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// A caller tries again under its Call-ID and tag (RFC 3261 §8.1.3.5) while another
/// peer is in a call under them: its call is placed.
#[tokio::test(start_paused = true)]
async fn a_retry_is_placed_whoever_took_its_identity_meanwhile() {
    let mut s = Scene::with("shared-identity-retry", to_mallory_or_to_bob(), |_| {}).await;
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    let to = header(&s.alice.answered(486, "INVITE").await, "To");
    s.alice.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "1") }).await;
    settle_until(|| s.sut.is_reaped()).await;
    s.mallory_breaks(&["cseq-in-dialog-order"]);
    s.mallory.send(invite("up", MALLORYS, "px")).await;
    asked(&mut s.mallory, "INVITE").await;

    s.alice.send(Sent { cseq: 2, ..invite("up", SOMEONE, "retry") }).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    let to = header(&s.alice.answered(486, "INVITE").await, "To");
    let ack = Sent { method: "ACK", to: &to, cseq: 2, ..invite("up", SOMEONE, "retry") };
    s.alice.send(ack).await;
    mallory_gives_up(&mut s, |sent| sent.text()).await;
    s.finish().await;
}

/// A peer that spends the message budget of a Call-ID, of its own or of the victim,
/// under the marks of a call it is no party to, is muted alone: the call goes on.
#[tokio::test(start_paused = true)]
async fn a_budget_another_peer_spends_ends_nothing_of_the_call_it_marks() {
    for told in EITHER_WAY {
        a_budget_another_spends_ends_nothing(told).await;
    }
}

async fn a_budget_another_spends_ends_nothing(told: Told) {
    let rules = ["no-to-tag-on-initial-request", "mid-dialog-tags", "cseq-in-dialog-order"];
    for (name, call) in [("own", "mallorys-own"), ("the-victims", "up")] {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
        let tune = |config: &mut B2buaConfig| config.max_messages_per_call_id = 60;
        let name = format!("shared-identity-budget-{name}");
        let mut s = Scene::told_with(told, &name, decision.build(), tune).await;
        let why = "it writes in a dialog that is none of its own";
        for rule in rules {
            s.h.waive(WaiverScope::rule(rule, why).on_party("mallory").conditional());
        }
        let why = "a peer muted under a Call-ID is not answered under it";
        s.h.waive(WaiverScope::rule("unknown-dialog-481", why).on_party("b2bua").conditional());
        let (hers, _his) = s.established().await;
        for n in 1..=150 {
            let (branch, target) = (format!("b{n}"), hers.target.as_str());
            let to = "<sip:bob@192.0.2.10>;tag=q";
            s.mallory
                .send(Sent { method: "OPTIONS", target, call, to, cseq: n, branch: &branch })
                .await;
        }
        s.h.advance(Duration::from_secs(1)).await;
        let answered = s.mallory.heard().await;
        assert!(!answered.is_empty() && answered.len() < 60, "muted: {}", answered.len());
        assert!(answered.iter().all(|a| a.starts_with("SIP/2.0 481 ")), "{answered:#?}");
        assert_eq!(s.alice.heard().await, Vec::<String>::new(), "{name}");
        s.hangs_up(&hers).await;
        s.finish().await;
    }
}

/// A caller that cancels hears its two answers at once: they are not left to the
/// bound the node holds them at most.
#[tokio::test(start_paused = true)]
async fn a_known_caller_that_cancels_is_answered_at_once() {
    let mut s = Scene::new("shared-identity-cancel").await;
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    s.alice.answered(180, "INVITE").await;
    s.alice.send(Sent { method: "CANCEL", ..invite("up", SOMEONE, "1") }).await;
    let mut read = vec![0; 4_096];
    let at_once = tokio::time::timeout(Duration::from_millis(50), async {
        let mut length = 0;
        while !read[..length].windows(8).any(|w| w == b"/2.0 487") {
            length += s.alice.0.read(&mut read[length..]).await.expect("reads");
        }
        length
    });
    let length = at_once.await.expect("both answers, at once");
    let text = String::from_utf8_lossy(&read[..length]).to_string();
    let answers: Vec<&str> = text.split_inclusive("\r\n\r\n").collect();
    let lines: Vec<&str> = answers.iter().map(|answer| first_line(answer)).collect();
    assert_eq!(lines, ["SIP/2.0 200 OK", "SIP/2.0 487 Request Terminated"]);
    let to = header(answers[1], "To");
    s.alice.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "1") }).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.finish().await;
}

/// A caller that spends the budget of its own Call-ID ends its call: the callee hears
/// it end.
#[tokio::test(start_paused = true)]
async fn the_budget_a_known_caller_spends_ends_its_own_call() {
    for told in EITHER_WAY {
        the_budget_a_caller_spends_ends_its_own_call(told).await;
    }
}

async fn the_budget_a_caller_spends_ends_its_own_call(told: Told) {
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
    let tune = |config: &mut B2buaConfig| config.max_messages_per_call_id = 60;
    let mut s = Scene::told_with(told, "shared-identity-own-budget", decision.build(), tune).await;
    let broken = [
        ("mid-dialog-tags", "alice"),
        ("no-to-tag-on-initial-request", "alice"),
        ("unknown-dialog-481", "b2bua"),
    ];
    for (rule, party) in broken {
        let why = "she floods her own Call-ID with a tag of no dialog, and is muted for it";
        s.h.waive(WaiverScope::rule(rule, why).on_party(party).conditional());
    }
    let (hers, _his) = s.established().await;
    let stray = Names { target: hers.target.clone(), to: "<sip:bob@192.0.2.10>;tag=q".into() };
    for n in 1..=100 {
        s.alice.send(stray.sent("OPTIONS", n + 1, &format!("b{n}"))).await;
    }
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(s.of_others(), (0, 0));
    s.h.advance(Duration::from_secs(60)).await;
    s.finish().await;
}
