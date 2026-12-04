//! Messages to the south home of a call that holds no live leg there
//! (ADR-0077 §4): a call whose dialled leg on the south home failed and was
//! re-routed to the north home, or a call on the north home alone reached
//! through its call mark naming a leg it does not hold. Each request is
//! answered 481 from the south home, each response dropped, and none ends,
//! refreshes or spends anything of the call: its lifetime cap, its idle
//! window and its Call-ID's budget trip are what they are without them. A
//! failed leg's late 2xx to its INVITE is owed its ACK and BYE from the south
//! home, as on a node of one home.

use std::time::Duration;

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::{Agent, Dialog, ServerTxn, WaiverScope};
use sip_message::SipMessage;

use super::wrong_home::{answers, waive_writing};
use super::{TwoHomes, HOME_SOUTH, NORTH, SOUTH};

/// The URI inside `contact`'s angle brackets.
fn uri_of(contact: &str) -> String {
    let start = contact.find('<').map_or(0, |at| at + 1);
    let end = contact.find('>').unwrap_or(contact.len());
    contact[start..end].to_string()
}

/// bob first on the south home, dave second on the north home.
fn rerouted_routes(p: &super::Parties) -> HomeRoutes {
    HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).route(NORTH, p.dave, NORTH)
}

/// dave alone, on the north home.
fn north_routes(p: &super::Parties) -> HomeRoutes {
    HomeRoutes::new(NORTH).route(NORTH, p.dave, NORTH)
}

/// A node of two homes whose lifetime cap is 20 messages, its reaper out of
/// the way.
async fn capped(name: &str, routes: fn(&super::Parties) -> HomeRoutes) -> TwoHomes {
    TwoHomes::start_with(name, routes, |sut| {
        sut.tune(|c| {
            c.max_messages_per_call_lifetime = 20;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await
}

/// A node of two homes whose reaper ends a call idle for 60 s, swept every
/// 30 s, its keepalive out of the way.
async fn reaping(name: &str, routes: fn(&super::Parties) -> HomeRoutes) -> TwoHomes {
    TwoHomes::start_with(name, routes, |sut| {
        sut.tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_idle_max_sec = 60;
            c.reaper_sweep_interval_sec = 30;
        })
    })
    .await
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

/// alice calls dave on the north home alone: the Request-URI her 2xx's
/// Contact gave her, and her dialog.
async fn north_call(run: &TwoHomes) -> (String, Dialog) {
    let (alice, dave) = (&run.alice, &run.dave);
    let mut call = alice.invite(dave).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = dave.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answer = call.expect(200).await;
    let dialog = call.ack().await;
    dave.receive("ACK").await;
    (uri_of(&stated_by_response(&answer, "Contact").expect("Contact")), dialog)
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

/// bob's 200 `n` to an INFO the node never sent on the leg of the INVITE
/// `refused`: its Via, mark and Call-ID that INVITE's.
fn bobs_200(refused: &ServerTxn, n: u32) -> Vec<u8> {
    let req = refused.request();
    let field = |name: &str| stated(req, name).expect(name);
    format!(
        "SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {from}\r\nTo: {to};tag=bob-late\r\n\
         Call-ID: {call_id}\r\nCSeq: {cseq} INFO\r\nContent-Length: 0\r\n\r\n",
        via = field("Via"),
        from = field("From"),
        to = field("To"),
        call_id = field("Call-ID"),
        cseq = n + 1,
    )
    .into_bytes()
}

/// An INFO carol writes at `cseq` to `target` under a Call-ID no leg holds.
fn carols_info(target: &str, carol: &Agent, cseq: u32) -> Vec<u8> {
    format!(
        "INFO {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-no-leg-{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:1555@{via}>;tag=carol-1555\r\n\
         To: <sip:1555@{HOME_SOUTH}>;tag=node-1555\r\n\
         Call-ID: no-leg-1555\r\n\
         CSeq: {cseq} INFO\r\n\
         Content-Length: 0\r\n\r\n",
        via = carol.addr(),
    )
    .into_bytes()
}

/// carol's 2xx `n` to an INVITE whose Via bears the call mark `mark` and a
/// leg the call does not hold.
fn carols_2xx(mark: &str, carol: &Agent, n: u32) -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/UDP {HOME_SOUTH};branch=z9hG4bK-no-leg-{n};cr={mark};lg=zz\r\n\
         From: <sip:1555@{HOME_SOUTH}>;tag=node-1555\r\nTo: <sip:1555@{at}>;tag=carol-{n}\r\n\
         Call-ID: no-leg-1555\r\nCSeq: 1 INVITE\r\nContact: <sip:carol@{at}>\r\n\
         Content-Length: 0\r\n\r\n",
        at = carol.addr(),
    )
    .into_bytes()
}

/// The methods of the requests queued at `agent`.
async fn requests(agent: &Agent) -> Vec<String> {
    let mut methods = Vec::new();
    while let Some(message) = agent.take_queued().await {
        if let SipMessage::Request(req) = message {
            methods.push(req.method().as_str().to_string());
        }
    }
    methods
}

/// alice hangs up on dave.
async fn hang_up(run: &TwoHomes, dialog: &mut Dialog) {
    let mut bye = dialog.bye().await;
    run.dave.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// The call is reaped at the sweep 60 s past its parties' last message, as
/// it is without the messages sent in between.
fn assert_reaped_on_time(run: &TwoHomes) {
    let reaped = run.sut.cdr_records();
    assert_eq!(reaped.len(), 1, "the call is reaped at the sweep 60 s past its last message");
    let reasons = reaped[0].events.iter().filter_map(|e| e.reason.as_deref()).collect::<Vec<_>>();
    assert!(reasons.contains(&"reaper-stale"), "the CDR names the reap: {reasons:?}");
}

/// Four times, 20 s apart, `send` sends the south home message `n`.
async fn every_20_s(run: &TwoHomes, send: impl Fn(u32) -> Vec<u8>, from: &Agent) {
    let south = run.sut.home_addr(SOUTH);
    for n in 1..=4 {
        run.h.advance(Duration::from_secs(20)).await;
        from.try_send_datagram(&send(n), south).await.expect("the message leaves");
    }
    run.h.advance(Duration::from_secs(15)).await;
}

/// bob, whose leg failed, floods the south home past the call's lifetime cap
/// in the dialog his INVITE would have opened: each INFO is answered 481 from
/// the south home and counted, and none crosses the cap.
#[tokio::test(start_paused = true)]
async fn a_failed_legs_peer_spends_nothing_of_the_lifetime_cap() {
    let run = capped("two-homes-failed-leg-cap", rerouted_routes).await;
    waive_writing(&run, "bob");
    let (refused, mut dialog) = rerouted(&run).await;
    let south = run.sut.home_addr(SOUTH);
    for cseq in 1..=30 {
        let info = bobs_info(&refused, &run.bob, cseq);
        run.bob.try_send_datagram(&info, south).await.expect("bob's INFO leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.bob).await, vec![481; 30], "each is answered 481");
    assert_eq!(run.sut.metrics().message_cap_lifetime_crossed_total(), 0, "the cap is not crossed");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 30, "each is counted");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// bob's INFOs every 20 s in the dialog of his failed leg refresh nothing:
/// the idle call is reaped at the sweep that reaps it without them.
#[tokio::test(start_paused = true)]
async fn a_failed_legs_peer_keeps_no_idle_call_alive() {
    let run = reaping("two-homes-failed-leg-idle", rerouted_routes).await;
    waive_writing(&run, "bob");
    let (refused, _dialog) = rerouted(&run).await;
    every_20_s(&run, |n| bobs_info(&refused, &run.bob, n), &run.bob).await;
    assert_eq!(answers(&run.bob).await, vec![481; 4], "each is answered 481");
    assert_reaped_on_time(&run);
    run.finish().await;
}

/// bob floods the south home under his failed leg's Call-ID past its
/// budget: the south home's count trips, and the trip ends nothing of the
/// call, which lives on the north home alone.
#[tokio::test(start_paused = true)]
async fn a_trip_under_a_failed_legs_call_id_ends_nothing() {
    let run = TwoHomes::start_with("two-homes-failed-leg-trip", rerouted_routes, |sut| {
        sut.tune(|c| {
            c.max_messages_per_call_id = 60;
            c.keepalive_interval_sec = 3_600;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await;
    waive_writing(&run, "bob");
    let why = "the south home's count of the Call-ID passes its budget and the transaction layer \
               mutes it there (ADR-0063 §4): the flood's tail is answered nothing";
    run.h.waive(WaiverScope::rule("unknown-dialog-481", why).on_party("b2bua/south"));
    let (refused, mut dialog) = rerouted(&run).await;
    let south = run.sut.home_addr(SOUTH);
    for cseq in 1..=40 {
        let info = bobs_info(&refused, &run.bob, cseq);
        run.bob.try_send_datagram(&info, south).await.expect("bob's INFO leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    let statuses = answers(&run.bob).await;
    assert!(statuses.iter().all(|s| *s == 481), "each answer is a 481: {statuses:?}");
    assert!(run.sut.txn_metrics().message_budget_trips() >= 1, "the south home's count trips");
    assert_eq!(run.sut.metrics().message_budget_trips(), 0, "the trip ends no call");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// The parties' 2xx under test answer INVITEs that are no live leg's: each
/// stays unACKed by design.
fn waive_unacked(run: &TwoHomes, party: &str) {
    let why = "a 2xx to an INVITE that is no live leg's draws nothing: the deviation under test";
    run.h.waive(WaiverScope::rule("unacked-2xx-not-cleared", why).on_party(party).conditional());
}

/// bob answers 200, every 20 s, an INFO the node never sent on his failed
/// leg, the Via bearing that leg's mark: no client transaction holds it, so
/// each is dropped and counted (RFC 3261 §18.1.2), draws nothing, and
/// refreshes nothing of the idle call.
#[tokio::test(start_paused = true)]
async fn a_failed_legs_stray_response_keeps_no_idle_call_alive() {
    let run = reaping("two-homes-failed-leg-response", rerouted_routes).await;
    waive_writing(&run, "bob");
    let why = "bob answers a request the node never sent: the stray response under test";
    run.h.waive(
        WaiverScope::rule("response-cseq-matches-transaction", why).on_party("bob").conditional(),
    );
    let (refused, _dialog) = rerouted(&run).await;
    every_20_s(&run, |n| bobs_200(&refused, n), &run.bob).await;
    assert!(requests(&run.bob).await.is_empty(), "nothing is sent bob");
    assert_eq!(run.sut.metrics().wrong_home_responses_total(), 4, "each is counted");
    assert_reaped_on_time(&run);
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
    let run = TwoHomes::start("two-homes-failed-leg-late-2xx", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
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

/// carol floods the south home past the lifetime cap of a call on the north
/// home alone, her INFOs bearing its call mark with a leg it does not hold:
/// each is answered 481 from the south home and counted, none crosses the
/// cap.
#[tokio::test(start_paused = true)]
async fn a_mark_naming_no_leg_spends_nothing_of_the_lifetime_cap() {
    let run = capped("two-homes-no-leg-cap", north_routes).await;
    waive_writing(&run, "carol");
    let (target, mut dialog) = north_call(&run).await;
    let target = target.replace(";leg=a", ";leg=zz");
    let south = run.sut.home_addr(SOUTH);
    for cseq in 1..=30 {
        let info = carols_info(&target, &run.carol, cseq);
        run.carol.try_send_datagram(&info, south).await.expect("carol's INFO leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.carol).await, vec![481; 30], "each is answered 481");
    assert_eq!(run.sut.metrics().message_cap_lifetime_crossed_total(), 0, "the cap is not crossed");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 30, "each is counted");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// carol's INFOs every 20 s bearing the mark of a leg the call does not hold
/// refresh nothing: the idle call is reaped on time.
#[tokio::test(start_paused = true)]
async fn a_mark_naming_no_leg_keeps_no_idle_call_alive() {
    let run = reaping("two-homes-no-leg-idle", north_routes).await;
    waive_writing(&run, "carol");
    let (target, _dialog) = north_call(&run).await;
    let target = target.replace(";leg=a", ";leg=zz");
    every_20_s(&run, |n| carols_info(&target, &run.carol, n), &run.carol).await;
    assert_eq!(answers(&run.carol).await, vec![481; 4], "each is answered 481");
    assert_reaped_on_time(&run);
    run.finish().await;
}

/// carol's 2xx every 20 s to an INVITE whose Via bears the call's mark and a
/// leg it does not hold: each is dropped and counted, draws nothing, and the
/// idle call is reaped on time.
#[tokio::test(start_paused = true)]
async fn a_via_naming_no_leg_keeps_no_idle_call_alive() {
    let run = reaping("two-homes-no-leg-2xx", north_routes).await;
    waive_writing(&run, "carol");
    waive_unacked(&run, "carol");
    let (target, _dialog) = north_call(&run).await;
    let mark = target
        .split(';')
        .find_map(|p| p.strip_prefix("callRef="))
        .expect("the Contact bears the call mark")
        .to_string();
    every_20_s(&run, |n| carols_2xx(&mark, &run.carol, n), &run.carol).await;
    assert!(requests(&run.carol).await.is_empty(), "nothing is sent carol");
    assert_eq!(run.sut.metrics().wrong_home_responses_total(), 4, "each is counted");
    assert_reaped_on_time(&run);
    run.finish().await;
}
