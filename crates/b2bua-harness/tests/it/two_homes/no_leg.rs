//! Messages to the south home of a call on the north home alone, reached
//! through its call mark naming a leg it does not hold (ADR-0080 §4). Each
//! request is answered 481 from the south home, each response dropped, and
//! none ends, refreshes or spends anything of the call: its lifetime cap and
//! its idle window are what they are without them.

use std::time::Duration;

use super::{ANSWER_SDP, OFFER_SDP};
use b2bua_harness::{stated_by_response, HomeRoutes};
use scenario_harness::{Agent, Dialog, WaiverScope};
use sip_message::SipMessage;

use super::wrong_home::{answers, waive_writing};
use super::{TwoHomes, HOME_SOUTH, NORTH, SOUTH};

/// The URI inside `contact`'s angle brackets.
fn uri_of(contact: &str) -> String {
    let start = contact.find('<').map_or(0, |at| at + 1);
    let end = contact.find('>').unwrap_or(contact.len());
    contact[start..end].to_string()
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

/// The parties' 2xx under test answer INVITEs that are no leg's: each stays
/// unACKed by design.
fn waive_unacked(run: &TwoHomes, party: &str) {
    let why = "a 2xx to an INVITE that is no leg's draws nothing: the deviation under test";
    run.h.waive(WaiverScope::rule("unacked-2xx-not-cleared", why).on_party(party).conditional());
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
