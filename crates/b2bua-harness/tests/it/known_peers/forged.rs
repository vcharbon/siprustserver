//! What an authenticated peer writes with the marks, the Call-IDs and the tags of
//! a call it is no party to: the call goes on as if nothing had come.

use super::*;

pub(super) const MALLORYS: &str = "sip:mallory@192.0.2.10:5060";
const NOBODY: &str = "sip:nobody@192.0.2.10:5060";
const MARKS: [&str; 3] = ["cr=", "lg=", "ci="];

/// `own`, a Via of this node, under the call marks of `victim`, another.
fn under_the_marks_of(victim: &str, own: &str) -> String {
    let is_mark = |param: &&str| MARKS.iter().any(|mark| param.starts_with(mark));
    let kept = own.split(';').filter(|param| !is_mark(param));
    kept.chain(victim.split(';').filter(is_mark)).collect::<Vec<_>>().join(";")
}

impl Scene {
    /// The callers are written to on their connections, their Contacts naming where
    /// nothing listens.
    pub(super) fn reached_where_connected(&self) {
        let why = "what is for a peer goes to it alone, wherever its Contact says (ADR-0087)";
        let waiver = WaiverScope::rule("mid-dialog-wire-destination", why).on_party("b2bua");
        self.h.waive(waiver);
    }

    /// Alice's first try, which Bob refuses: what a request marks the call with that her
    /// next try under the same identity opens.
    async fn marks_of_a_first_try(&mut self, release: &watch::Sender<bool>) -> String {
        release.send_replace(true);
        self.alice.send(invite("up", SOMEONE, "1")).await;
        let mut ringing = self.bob.receive("INVITE").await;
        ringing.respond(180, "Ringing").await;
        let (target, _) = target_and_to(&self.alice.answered(180, "INVITE").await);
        ringing.respond(486, "Busy Here").await;
        self.bob.receive("ACK").await;
        let to = header(&self.alice.answered(486, "INVITE").await, "To");
        let ack = Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "1") };
        self.alice.send(ack).await;
        settle_until(|| self.sut.is_reaped()).await;
        release.send_replace(false);
        target
    }

    /// Its call nobody answers ends at the node's setup bound: `sent`, its INVITE,
    /// is refused and acknowledged.
    async fn mallory_is_given_up(&mut self, sent: Sent<'_>) {
        self.h.advance(Duration::from_secs(150)).await;
        let heard = self.mallory.heard().await;
        let refused = heard.iter().find(|m| header(m, "CSeq").ends_with("INVITE"));
        let to = header(refused.expect("refused"), "To");
        self.mallory.write(&Sent { method: "ACK", to: &to, ..sent }.text()).await;
        self.h.advance(Duration::from_secs(150)).await;
    }
}

pub(super) fn to_mallory_or_to_bob() -> impl CallDecisionEngine {
    let route = |req: &NewCallRequest| {
        let host = if req.ruri.contains("mallory") { "192.0.2.7" } else { "192.0.2.2" };
        let port = if req.ruri.contains("mallory") { 49152 } else { 5060 };
        NewCallResponse::Route(route_to(host, port))
    };
    ScriptedDecisionEngine::builder().fallback(route).build()
}

/// The first request of `method` among what `party` heard.
pub(super) async fn asked(party: &mut Caller, method: &str) -> String {
    let heard = party.heard().await;
    let asked = heard.iter().find(|m| m.starts_with(&format!("{method} ")));
    asked.unwrap_or_else(|| panic!("no {method} in {heard:#?}")).clone()
}

/// `status` to `own`, a request this node sent its sender, with what names the
/// dialog and the call of `victim`.
fn answer_naming(victim: &str, own: &str, status: &str, body: &str) -> String {
    let via = under_the_marks_of(&header(victim, "Via"), &header(own, "Via"));
    let to = header(victim, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=forged") };
    let typed = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "SIP/2.0 {status}\r\nVia: {via}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\n\
         Contact: <sip:m@192.0.2.7:49152;transport=tcp>\r\n{typed}Content-Length: {}\r\n\r\n{body}",
        header(victim, "From"),
        header(victim, "Call-ID"),
        header(own, "CSeq"),
        body.len(),
    )
}

/// A peer that answers its own INVITE under the marks of a ringing call answers its
/// own call alone.
#[tokio::test(start_paused = true)]
async fn an_answer_marking_another_call_answers_its_own() {
    for told in EITHER_WAY {
        an_answer_marking_another_call_answers_its_own_told(told).await;
    }
}

async fn an_answer_marking_another_call_answers_its_own_told(told: Told) {
    let mut s = Scene::told_with(told, "known-peers-marks", to_mallory_or_to_bob(), |_| {}).await;
    s.mallory_breaks(&["response-echoes-request-via", "unacked-2xx-not-cleared"]);
    let why = "the 2xx names a dialog that is not the one its INVITE opens";
    s.h.waive(WaiverScope::rule("no-ack-to-dialog-creating-2xx", why).on_party("b2bua"));
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    let victim = String::from_utf8_lossy(ringing.request().image()).to_string();

    s.mallory.send(invite("own", MALLORYS, "o1")).await;
    let own = asked(&mut s.mallory, "INVITE").await;
    s.mallory.write(&answer_naming(&victim, &own, "200 OK", ANSWER_SDP)).await;

    assert_eq!(s.alice.heard().await, Vec::<String>::new(), "nobody answered her");
    assert_eq!(s.sut.metrics().response_marks_rewritten_total(), 1);
    ringing.respond(486, "Busy Here").await;
    let refused = s.alice.answered(486, "INVITE").await;
    let to = header(&refused, "To");
    s.alice.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "1") }).await;
    s.mallory_is_given_up(invite("own", MALLORYS, "o1")).await;
    s.finish().await;
}

/// A peer that answers the probe of its own leg 481 under the marks of another call
/// ends nothing of it.
#[tokio::test(start_paused = true)]
async fn a_481_marking_another_call_ends_nothing_of_it() {
    let mut s = Scene::with("known-peers-marks-481", to_mallory_or_to_bob(), |_| {}).await;
    s.mallory_breaks(&["response-echoes-request-via"]);
    s.reached_where_connected();
    s.mallory.send(invite("own", SOMEONE, "o1")).await;
    let mut its = s.bob.receive("INVITE").await;
    its.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let (target, to) = target_and_to(&s.mallory.answered(200, "INVITE").await);
    let ack = Sent { method: "ACK", target: &target, call: "own", to: &to, cseq: 1, branch: "o2" };
    s.mallory.send(ack).await;
    s.bob.receive("ACK").await;
    let (hers, _his) = s.established().await;

    let (mut own, mut victim) = (None, None);
    s.h.advance(Duration::from_secs(29)).await;
    for _ in 0..20 {
        let probe = |heard: Vec<String>| heard.into_iter().find(|m| m.starts_with("OPTIONS "));
        own = own.or(probe(s.mallory.heard().await));
        victim = victim.or(probe(s.alice.heard().await));
        if own.is_some() && victim.is_some() {
            break;
        }
        s.h.advance(Duration::from_millis(200)).await;
    }
    let (own, victim) = (own.expect("its probe"), victim.expect("her probe"));
    for _ in 0..2 {
        s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    }
    s.mallory.write(&answer_naming(&victim, &own, "481 Gone", "")).await;

    let heard = s.alice.heard().await;
    assert!(!heard.iter().any(|m| m.starts_with("BYE ")), "{heard:#?}");
    let able = "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS\r\nSupported: 100rel\r\n\
                Accept: application/sdp\r\nContent-Length";
    s.alice.write(&ok_to(&victim).replace("Content-Length", able)).await;
    s.hangs_up(&hers).await;
    let bye = Sent { method: "BYE", target: &target, call: "own", to: &to, cseq: 2, branch: "o3" };
    s.mallory.send(bye).await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.finish().await;
}

/// A call whose INVITE waits for its turn spends nothing of its queue, nor of its
/// message cap, on what another peer sends it.
#[tokio::test(start_paused = true)]
async fn what_another_peer_sends_a_call_that_waits_costs_it_nothing() {
    for told in EITHER_WAY {
        what_another_peer_sends_a_call_that_waits_costs_it_nothing_told(told).await;
    }
}

async fn what_another_peer_sends_a_call_that_waits_costs_it_nothing_told(told: Told) {
    let (release, released) = watch::channel(false);
    let mut s = Scene::told_with(told, "known-peers-flood", Held { released }, |c| {
        c.event_dispatch_concurrency = 4;
        c.new_call_permit_share_percent = 50;
        c.call_control_timeout_ms = 60_000;
        c.max_messages_per_call_lifetime = 50;
    })
    .await;
    let target = s.marks_of_a_first_try(&release).await;
    let mut holders = Vec::new();
    for (n, call) in [(3, "first"), (4, "second")] {
        let mut holder = connect(&s.net, &format!("192.0.2.{n}:49152")).await;
        holder.send(invite(call, NOBODY, "1")).await;
        holders.push((holder, call));
    }
    s.h.advance(Duration::from_millis(300)).await;
    s.alice.send(Sent { cseq: 2, ..invite("up", SOMEONE, "r") }).await;
    s.h.advance(Duration::from_millis(100)).await;

    let to = "<sip:bob@192.0.2.10>;tag=x";
    for n in 0..200 {
        let (call, branch) = (format!("m{n}"), format!("f{n}"));
        let bye =
            Sent { method: "BYE", target: &target, call: &call, to, cseq: 1, branch: &branch };
        s.mallory.send(bye).await;
    }
    let refused = s.mallory.heard().await;
    assert!(refused.iter().all(|a| a.starts_with("SIP/2.0 481 ")), "{refused:#?}");
    assert_eq!(s.of_others(), (200, 0), "each refused as it came");

    release.send_replace(true);
    for (holder, call) in &mut holders {
        let to = header(&holder.answered(404, "INVITE").await, "To");
        holder.send(Sent { method: "ACK", to: &to, ..invite(call, NOBODY, "1") }).await;
    }
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let (target, to) = target_and_to(&s.alice.answered(200, "INVITE").await);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 2, "2")).await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(5)).await;
    assert!(s.bob.take_queued().await.is_none(), "the call is up");
    s.alice.send(hers.sent("BYE", 3, "bye")).await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.alice.answered(200, "BYE").await;
    drop(holders);
    s.finish().await;
}

/// A call another peer opens under the identity of the callee's dialog does not
/// stand in for it: the callee's CANCEL reaches its own re-INVITE.
#[tokio::test(start_paused = true)]
async fn a_call_under_the_callees_identity_takes_nothing_of_the_callees() {
    let mut s = Scene::with("known-peers-index", to_mallory_or_to_bob(), |_| {}).await;
    let (hers, mut his) = s.established().await;
    s.reached_where_connected();
    let (tag, call_id) = (his.local_tag().to_string(), his.call_id().to_string());
    let length = |less: usize| format!("Content-Length: {}\r\n", OFFER_SDP.len() - less);
    let of_his = |text: String| {
        text.replace("tag=up", &format!("tag={tag}"))
            .replace("Call-ID: up@192.0.2.1", &format!("Call-ID: {call_id}"))
            .replace("o=alice ", "o=bob ")
            .replace(&length(0), &length(2))
    };
    let own = |method| Sent { method, cseq: 2_000, ..invite("up", MALLORYS, "ix") };
    s.mallory.write(&of_his(own("INVITE").text())).await;
    asked(&mut s.mallory, "INVITE").await;

    let mut reinvite = his.reinvite(Some(ANSWER_SDP)).await;
    let asked_her = asked(&mut s.alice, "INVITE").await;
    s.alice.write(&ok_to(&asked_her).replace("200 OK", "180 Ringing")).await;
    reinvite.expect(180).await;
    let mut cancelled = reinvite.cancel().await;
    cancelled.expect(200).await;
    let cancel = asked(&mut s.alice, "CANCEL").await;
    s.alice.write(&ok_to(&cancel)).await;
    s.alice.write(&ok_to(&asked_her).replace("200 OK", "487 Request Terminated")).await;
    asked(&mut s.alice, "ACK").await;
    reinvite.expect(487).await;
    s.hangs_up(&hers).await;
    s.h.advance(Duration::from_secs(150)).await;
    let refused = s.mallory.heard().await;
    let refused = refused.iter().find(|m| header(m, "CSeq").ends_with("INVITE"));
    let to = header(refused.expect("nobody answered it"), "To");
    s.mallory.write(&of_his(Sent { to: &to, ..own("ACK") }.text())).await;
    s.finish().await;
}

/// The PRACK a released call still answers is that of the party it showed the
/// provisional to.
#[tokio::test(start_paused = true)]
async fn a_late_prack_of_another_peer_takes_nothing_of_the_callers() {
    for told in EITHER_WAY {
        a_late_prack_of_another_peer_takes_nothing_of_the_callers_told(told).await;
    }
}

async fn a_late_prack_of_another_peer_takes_nothing_of_the_callers_told(told: Told) {
    let mut s = Scene::told(told, "known-peers-late-prack").await;
    s.mallory_breaks(&["cseq-in-dialog-order"]);
    let why = "a PRACK that crossed the final of its INVITE is late by design";
    s.h.waive(WaiverScope::rule("prack-after-invite-failure", why).on_party("alice"));
    let supports = "Max-Forwards: 70\r\nSupported: 100rel\r\n";
    let text = invite("up", SOMEONE, "1").text().replace("Max-Forwards: 70\r\n", supports);
    s.alice.write(&text).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER_SDP).await;
    let shown = s.alice.heard().await.remove(0);
    ringing.respond(486, "Busy Here").await;
    let heard = s.alice.heard().await;
    let busy = heard.iter().find(|m| m.starts_with("SIP/2.0 486 ")).expect("refused");
    let to = header(busy, "To");
    s.alice.send(Sent { method: "ACK", to: &to, ..invite("up", SOMEONE, "1") }).await;
    settle_until(|| s.sut.is_reaped()).await;

    let (target, to) = target_and_to(&shown);
    let rack = format!("RAck: {} 1 INVITE\r\nContent-Length", header(&shown, "RSeq"));
    let prack = |cseq, branch: &str| {
        let sent = Sent { method: "PRACK", target: &target, call: "up", to: &to, cseq, branch };
        sent.text().replace("Content-Length", &rack)
    };
    s.mallory.write(&prack(10, "theirs")).await;
    s.mallory.answered(481, "PRACK").await;
    s.alice.write(&prack(2, "hers")).await;
    s.alice.answered(200, "PRACK").await;
    s.finish().await;
}
