//! A leg's own messages on its own home, whatever the leg's state (ADR-0080
//! §4): a node of two homes judges them as a node of one home does. A
//! caller's PRACK after her CANCEL, her challenged INVITE's authenticated
//! retry, and a merged copy of her cancelled INVITE get what they get on one
//! home; a failed leg's late 2xx once its call is released is ACKed and BYEd
//! from its home; and a call its failed leg's peer keeps writing to still
//! ends at its maximum duration.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::{Agent, Dialog, Harness, Party, ServerTxn, WaiverScope};
use sip_message::{SipMessage, SipResponse};

use super::wrong_home::{answers, waive_writing};
use super::{TwoHomes, ANSWER_SDP, COPY_FROM_ANOTHER, HOME_NORTH, NORTH, OFFER_SDP, SOUTH};

/// bob on the south home.
fn bob_south(p: &super::Parties) -> HomeRoutes {
    HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
}

/// The URI inside `contact`'s angle brackets.
fn uri_of(contact: &str) -> String {
    let start = contact.find('<').map_or(0, |at| at + 1);
    let end = contact.find('>').unwrap_or(contact.len());
    contact[start..end].to_string()
}

/// alice, on the north home, PRACKs bob's reliable 180 after her CANCEL,
/// while bob's 487 is still to come: her PRACK is answered 200 from her
/// home, as on a node of one home (RFC 3262 §3).
#[tokio::test(start_paused = true)]
async fn a_callers_prack_after_her_cancel_is_answered_from_her_home() {
    let run = TwoHomes::start("two-homes-own-prack-after-cancel", bob_south).await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice
        .invite(bob)
        .with_sdp(OFFER_SDP)
        .with_header("Supported", "100rel")
        .through(run.sut.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_header("Require", "100rel").with_header("RSeq", "4711").await;
    let ringing = call.expect(180).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let mut late = call.try_prack(&ringing).await.expect("alice PRACKs the reliable 180");
    late.expect(200).await;
    call.expect(487).await;
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 0, "her home judges her PRACK");
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    run.h.advance(Duration::from_secs(1)).await;
    run.finish().await;
}

/// Once armed, holds the next turn taken on a routing decision's answer at
/// the point its messages left, until opened.
struct HeldLeft {
    armed: AtomicBool,
    open: tokio::sync::watch::Receiver<bool>,
}

impl b2bua::TurnProbe for HeldLeft {
    fn reached(&self, mark: &b2bua::TurnMark<'_>) -> Option<b2bua::turn_probe::Hold> {
        let answer_left = mark.point == b2bua::TurnPoint::Left && mark.on_answer;
        if !answer_left || !self.armed.swap(false, Ordering::SeqCst) {
            return None;
        }
        let mut open = self.open.clone();
        Some(Box::pin(async move {
            let _ = open.wait_for(|o| *o).await;
        }))
    }
}

/// bob, on the south home, challenges alice's INVITE 407; her authenticated
/// retry (her Call-ID and From-tag, CSeq + 1, RFC 3261 §22.2) reaches her
/// home while the challenged call's last turn is still running: it is routed
/// once that call is gone, as on a node of one home, and bob answers it.
#[tokio::test(start_paused = true)]
async fn a_challenged_callers_retry_is_routed_from_her_home() {
    let (open, gate) = tokio::sync::watch::channel(false);
    let held = Arc::new(HeldLeft { armed: false.into(), open: gate });
    let probe = b2bua::TurnProbes::new(held.clone());
    let run = TwoHomes::start_with("two-homes-own-challenged-retry", bob_south, |sut| {
        sut.turn_probe(probe)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let (call_id, tag) = ("challenged-1555@192.0.2.1", "challenged-tag");
    let mut first = alice
        .invite(bob)
        .identity(call_id, tag)
        .with_sdp(OFFER_SDP)
        .through(run.sut.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    held.armed.store(true, Ordering::SeqCst);
    uas.respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"south\", nonce=\"n1\"")
        .await;
    bob.receive("ACK").await;
    first.expect(407).await;
    let authorization = format!(
        "Digest username=\"alice\", realm=\"south\", nonce=\"n1\", uri=\"sip:bob@{}\", \
         response=\"0123456789abcdef0123456789abcdef\"",
        bob.addr()
    );
    let mut retry = alice
        .invite(bob)
        .identity(call_id, tag)
        .cseq(Party::Caller.first_cseq() + 1)
        .with_header("Proxy-Authorization", &authorization)
        .with_sdp(OFFER_SDP)
        .through(run.sut.addr)
        .send()
        .await;
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(run.sut.active_calls(), 1, "the challenged call is still resident");
    open.send_replace(true);
    run.h.advance(Duration::from_millis(500)).await;
    let mut uas = bob.receive("INVITE").await;
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 0, "her home judges her retry");
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    retry.expect(200).await;
    let mut dialog = retry.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}

/// The ACK of the non-2xx final `answer` to the INVITE `invite`, sent as
/// written (RFC 3261 §17.1.1.3).
fn ack_of(invite: &str, answer: &SipResponse) -> Vec<u8> {
    let line = |name: &str| {
        invite.lines().find(|l| l.starts_with(name)).expect("a line of the INVITE").to_string()
    };
    let target = invite.lines().next().and_then(|l| l.split(' ').nth(1)).expect("a Request-URI");
    format!(
        "ACK {target} SIP/2.0\r\n{via}\r\nMax-Forwards: 70\r\n{from}\r\nTo: {to}\r\n{call_id}\r\n\
         CSeq: {cseq} ACK\r\nContent-Length: 0\r\n\r\n",
        via = line("Via:"),
        from = line("From:"),
        to = stated_by_response(answer, "To").expect("the final's To"),
        call_id = line("Call-ID:"),
        cseq = answer.cseq().seq(),
    )
    .into_bytes()
}

/// The finals queued at `agent`; a request queued there fails the test.
async fn finals(agent: &Agent) -> Vec<SipResponse> {
    let mut finals = Vec::new();
    while let Some(message) = agent.take_queued().await {
        match message {
            SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
            SipMessage::Response(_) => {}
            SipMessage::Request(req) => panic!("{} got a {} request", agent.name(), req.method()),
        }
    }
    finals
}

/// alice CANCELs her call to bob, on the south home, once he rings; bob
/// answers the CANCEL and holds his 487; dave, on alice's network, sends her
/// home a copy of her INVITE (her Call-ID, From-tag and CSeq on a branch of
/// its own): it is refused 482 as a merged request (RFC 3261 §8.2.2.2), as on
/// a node of one home.
#[tokio::test(start_paused = true)]
async fn a_merged_copy_of_a_cancelled_invite_on_the_callers_home_is_refused_482() {
    let h = Harness::of_unnamed_peers("two-homes-own-merged-copy", COPY_FROM_ANOTHER);
    let run = TwoHomes::start_on(h, bob_south, |sut| sut).await;
    let (alice, bob, dave) = (&run.alice, &run.bob, &run.dave);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    run.h.advance(Duration::from_millis(50)).await;
    let copy = String::from_utf8_lossy(call.wire())
        .replacen(&alice.addr().to_string(), &dave.addr().to_string(), 1)
        .replacen("branch=z9hG4bK", "branch=z9hG4bKcopy", 1);
    let north = super::home(HOME_NORTH);
    dave.try_send_datagram(copy.as_bytes(), north).await.expect("the copy leaves");
    run.h.advance(Duration::from_millis(200)).await;
    let finals = finals(dave).await;
    assert_eq!(finals.len(), 1, "the copy gets one final");
    assert_eq!(finals[0].status(), 482, "merged with alice's INVITE");
    dave.try_send_datagram(&ack_of(&copy, &finals[0]), north).await.expect("its ACK leaves");
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    run.h.advance(Duration::from_secs(40)).await;
    run.finish().await;
}

/// bob, first on the south home, then dave on the north home.
fn rerouted_routes(p: &super::Parties) -> HomeRoutes {
    HomeRoutes::new(NORTH)
        .route(NORTH, p.bob, SOUTH)
        .route(NORTH, p.dave, NORTH)
        .max_duration_ms(60_000)
}

/// alice calls; bob on the south home refuses 503 and the call is re-routed
/// to dave on the north home, which answers: the INVITE bob refused, and
/// alice's dialog.
async fn rerouted(run: &TwoHomes) -> (ServerTxn, Dialog) {
    let (alice, bob, dave) = (&run.alice, &run.bob, &run.dave);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut refused = bob.receive("INVITE").await;
    refused.respond(503, "Service Unavailable").await;
    bob.receive("ACK").await;
    let mut uas = dave.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    dave.receive("ACK").await;
    (refused, dialog)
}

/// An INFO bob writes at `cseq` in the dialog the INVITE `refused` would
/// have opened, to the Contact it gave him, under its Call-ID.
fn bobs_info(refused: &ServerTxn, bob: &Agent, cseq: u32) -> Vec<u8> {
    let req = refused.request();
    let field = |name: &str| stated(req, name).expect(name);
    format!(
        "INFO {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-failed-leg-{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: {to};tag=bob-failed-leg\r\n\
         To: {from}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} INFO\r\n\
         Content-Length: 0\r\n\r\n",
        target = uri_of(&field("Contact")),
        via = bob.addr(),
        to = field("To"),
        from = field("From"),
        call_id = field("Call-ID"),
    )
    .into_bytes()
}

/// bob, whose leg on the south home failed, writes an INFO to that home
/// every 10 s of alice's call with dave, the last 10 s before its maximum
/// duration: each is judged on bob's home, and the call is ended at its
/// maximum duration from its answer all the same, which no message re-arms.
#[tokio::test(start_paused = true)]
async fn a_call_its_failed_legs_peer_writes_to_ends_at_its_maximum_duration() {
    let run = TwoHomes::start_with("two-homes-own-failed-leg-duration", rerouted_routes, |sut| {
        sut.tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await;
    waive_writing(&run, "bob");
    let (refused, _dialog) = rerouted(&run).await;
    let south = run.sut.home_addr(SOUTH);
    for cseq in 1..=5 {
        run.h.advance(Duration::from_secs(10)).await;
        run.bob.try_send_datagram(&bobs_info(&refused, &run.bob, cseq), south).await.expect("INFO");
    }
    run.h.advance(Duration::from_secs(9)).await;
    assert_eq!(answers(&run.bob).await.len(), 5, "each INFO is answered");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 0, "bob's home judges each");
    assert!(
        run.alice.try_receive_tolerating("BYE", &[]).await.is_none(),
        "the call is not ended before its maximum duration"
    );
    run.h.advance(Duration::from_secs(1)).await;
    let at_alice = run.alice.try_receive_tolerating("BYE", &[]).await;
    let at_dave = run.dave.try_receive_tolerating("BYE", &[]).await;
    let (Some(mut at_alice), Some(mut at_dave)) = (at_alice, at_dave) else {
        panic!("the call is ended at its maximum duration")
    };
    at_alice.respond(200, "OK").await;
    at_dave.respond(200, "OK").await;
    run.finish().await;
}

/// bob's 200 to the INVITE he rang and refused, under his 180's tag, Via and
/// CSeq, answering alice's offer: a callee answering after its own final.
fn bobs_late_invite_200(run: &TwoHomes) -> Vec<u8> {
    let south = run.sut.home_addr(SOUTH);
    let ringing = run
        .h
        .wire_entries()
        .into_iter()
        .find(|e| e.from == run.bob.addr() && e.to == south && e.raw.starts_with(b"SIP/2.0 180 "))
        .expect("bob's 180");
    let text = String::from_utf8_lossy(&ringing.raw).to_string();
    let (head, _) = text.split_once("\r\n\r\n").expect("the 180's head");
    let lines: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter(|l| !l.to_ascii_lowercase().starts_with("content-"))
        .collect();
    format!(
        "SIP/2.0 200 OK\r\n{}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{ANSWER_SDP}",
        lines.join("\r\n"),
        ANSWER_SDP.len()
    )
    .into_bytes()
}

/// bob on the south home rings, refuses alice's INVITE 486, which ends her
/// call, then answers it 200 inside Timer D: the dialog it confirms at bob is
/// owed an ACK and a BYE (RFC 3261 §13.2.2.4, §15), each from the south home,
/// as on a node of one home.
#[tokio::test(start_paused = true)]
async fn a_failed_legs_late_2xx_is_acked_and_byed_from_its_home() {
    let run = TwoHomes::start("two-homes-failed-leg-late-2xx", bob_south).await;
    let why = "bob answers 200 the INVITE he refused 486: the late 2xx this test ends";
    run.h.waive(WaiverScope::rule("single-final-per-server-txn", why).on_party("bob"));
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(486, "Busy Here").await;
    call.expect(486).await;
    bob.receive("ACK").await;
    let south = run.sut.home_addr(SOUTH);
    let late = bobs_late_invite_200(&run);
    run.bob.try_send_datagram(&late, south).await.expect("the late 200 leaves");
    let ack = run.bob.receive("ACK").await;
    let mut bye = run.bob.receive("BYE").await;
    assert_eq!(bye.request().to().tag(), ack.request().to().tag(), "the BYE ends that dialog");
    bye.respond(200, "OK").await;
    let entries = run.h.snapshot_report().entries();
    let to_bob: Vec<_> = entries.iter().filter(|e| e.to == run.bob.addr()).collect();
    assert!(to_bob.iter().all(|e| e.from == south), "each leaves from the south home");
    run.finish().await;
}
