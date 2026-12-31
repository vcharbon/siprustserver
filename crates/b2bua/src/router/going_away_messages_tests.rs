//! Every kind of message a peer may send on a call going away, each sent over
//! and over: what it writes on the stream the calls beside it are replicated
//! on, and what bounds it (ADR-0057 §4). Whatever the message, no record the
//! call leaves is past twice the record-size cap, and each message counts in
//! the window whose limits, doubled, end the call.

use std::time::Duration;

use b2bua_core::turn_driver::{Driver, Session, Step, ALICE, BOB, CALL_ID};
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState, MsgpackCodec};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use super::process::process;
use super::resolve::resolve;
use super::test_support::{node_with, Node};
use crate::config::Cap;
use crate::store::CallTopology;

/// How many times each message is sent.
const SENT: i64 = 60;

/// The tag a message states anew at each sending.
const NEW: &str = "newtag";

/// Past the wait of a turn's messages on a backup that applies nothing.
const SENT_AWAY: Duration = Duration::from_millis(200);

/// What a message costs, sent over and over.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cost {
    /// No write: what it leaves on the record stops at twice the cap.
    NoWrite,
    /// The first changes the call and is written, its copies are not.
    OneWrite,
    /// Each opens a dialog and is written, until twice the cap ends the call.
    WritesToTheCap,
    /// The first ends the call.
    Ends,
}
use Cost::{Ends, NoWrite, OneWrite, WritesToTheCap};

/// A call going away, by the events that land it.
type Reach = fn(&Driver) -> Session<'_>;

/// She gave up on bob's ring: his INVITE is CANCELled, hers refused.
fn cancelled(driver: &Driver) -> Session<'_> {
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 180), Step::AliceCancels]);
    call
}

/// Bridged, then bob hung up: her BYE is unanswered.
fn he_hung_up(driver: &Driver) -> Session<'_> {
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 200), Step::AliceAcks, Step::Sends("b-1", Method::Bye)]);
    call
}

/// Bridged, then alice hung up: his BYE is unanswered.
fn she_hung_up(driver: &Driver) -> Session<'_> {
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 200), Step::AliceAcks, Step::Sends("a", Method::Bye)]);
    call
}

/// Bob hung up ahead of her ACK: her BYE waits for it, her dialog confirmed.
fn her_bye_held(driver: &Driver) -> Session<'_> {
    let mut call = driver.dial();
    call.run([Step::Answers("b-1", 200), Step::Sends("b-1", Method::Bye)]);
    call
}

/// Her `method` under a To-tag nobody gave.
fn astray(method: &str) -> Step {
    let text = format!(
        "{method} sip:b2bua@127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {ALICE};branch=z9hG4bK-{NEW}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag={NEW}\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 7 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    );
    Step::Raw("a", text)
}

/// The leg a row's message arrives on, its name, its step, the state of the
/// call and its cost.
type Row = (&'static str, &'static str, fn() -> Step, Reach, Cost);

const ROWS: &[Row] = &[
    ("b-1", "a ring under a new tag", || Step::ForkAnswers(NEW, 180), cancelled, NoWrite),
    ("b-1", "his ring again", || Step::Answers("b-1", 180), cancelled, NoWrite),
    (
        "b-1",
        "a reliable ring under a new tag",
        || Step::ForkAnswersReliably(NEW, 183),
        cancelled,
        WritesToTheCap,
    ),
    ("b-1", "one reliable ring", || Step::AnswersReliably("b-1", 183), cancelled, OneWrite),
    ("b-1", "a 2xx under a new tag", || Step::ForkAnswers(NEW, 200), cancelled, WritesToTheCap),
    ("b-1", "one 2xx past the CANCEL", || Step::Answers("b-1", 200), cancelled, OneWrite),
    ("b-1", "copies of a taken 2xx", || Step::Answers("b-1", 200), she_hung_up, NoWrite),
    (
        "b-1",
        "a fork's 2xx past the BYE",
        || Step::ForkAnswers(NEW, 200),
        she_hung_up,
        WritesToTheCap,
    ),
    ("a", "PRACK past the 487", || Step::Sends("a", Method::Prack), cancelled, NoWrite),
    ("a", "ACK of the 487", || Step::AliceAcksRefusal, cancelled, NoWrite),
    ("a", "INFO past the 487", || Step::Sends("a", Method::Info), cancelled, NoWrite),
    ("a", "copies of the 2xx's ACK", || Step::AliceAcks, he_hung_up, NoWrite),
    ("a", "INFO past the BYE", || Step::Sends("a", Method::Info), he_hung_up, NoWrite),
    ("a", "re-INVITE past the BYE", || Step::Sends("a", Method::Invite), he_hung_up, NoWrite),
    ("a", "UPDATE past the BYE", || Step::Sends("a", Method::Update), he_hung_up, NoWrite),
    ("a", "PRACK past the BYE", || Step::Sends("a", Method::Prack), he_hung_up, NoWrite),
    ("a", "REFER past the BYE", || Step::Sends("a", Method::Refer), he_hung_up, NoWrite),
    ("a", "NOTIFY past the BYE", || Step::Sends("a", Method::Notify), he_hung_up, NoWrite),
    ("a", "a BYE crossing the BYE", || Step::Sends("a", Method::Bye), he_hung_up, Ends),
    ("a", "INFO naming no dialog", || astray("INFO"), he_hung_up, NoWrite),
    ("a", "BYE naming no dialog", || astray("BYE"), he_hung_up, NoWrite),
    ("a", "a stray CANCEL", || astray("CANCEL"), he_hung_up, NoWrite),
    ("a", "OPTIONS, no ACK", || Step::Sends("a", Method::Options), her_bye_held, NoWrite),
    ("a", "INFO, no ACK", || Step::Sends("a", Method::Info), her_bye_held, NoWrite),
    ("a", "re-INVITE, no ACK", || Step::Sends("a", Method::Invite), her_bye_held, NoWrite),
    ("a", "UPDATE, no ACK", || Step::Sends("a", Method::Update), her_bye_held, NoWrite),
    ("a", "REFER, no ACK", || Step::Sends("a", Method::Refer), her_bye_held, NoWrite),
    ("a", "SUBSCRIBE, no ACK", || Step::Sends("a", Method::Subscribe), her_bye_held, NoWrite),
    ("a", "NOTIFY, no ACK", || Step::Sends("a", Method::Notify), her_bye_held, NoWrite),
    ("a", "PRACK, no ACK", || Step::Sends("a", Method::Prack), her_bye_held, NoWrite),
    ("a", "MESSAGE, no ACK", || Step::Sends("a", Method::Message), her_bye_held, NoWrite),
    ("a", "BYE, no ACK", || Step::Sends("a", Method::Bye), her_bye_held, Ends),
];

/// The length of `call`'s encoded body and of its index keys.
fn length(call: &Call) -> u64 {
    let keys: usize = call::call_index_keys(call).iter().map(String::len).sum();
    let body = MsgpackCodec::new().encoded_len(call).expect("the call encodes");
    body + u64::try_from(keys).expect("a length")
}

/// `w0`, its rings on and its record-size cap `cap`, serving `call`, which
/// `w1` backs up; the window's limits are past what a row sends.
async fn serving(call: &Call, cap: u64) -> Node {
    let node = node_with("w0", |c| {
        c.cdr.message_ring = 512;
        c.caps.record_bytes = cap;
        c.max_messages_per_call = 10_000;
        c.max_events_per_call = 10_000;
    })
    .await;
    let placed = Some(CallTopology::new("w0", "w1", 1, 0));
    node.core.router_ctx().state.create(call.clone(), placed);
    node
}

/// The `n`th sending of `step` on `call` from the peer on `leg`: a request
/// takes the peer's next number and a branch of its own, an answer neither.
fn sent(call: &mut Session<'_>, leg: &str, step: Step, n: i64) -> CallEvent {
    let mut said = call.clone();
    let anew = [(NEW, format!("{n}{NEW}")), ("z9hG4bK-lane-", format!("z9hG4bK-{n}-"))];
    let edit = |raw: &[u8]| {
        let text = String::from_utf8_lossy(raw).into_owned();
        anew.iter().fold(text, |text, (from, to)| text.replace(from, to)).into_bytes()
    };
    said.step_edited(step, &edit);
    let (_, raw) = said.texts().last().expect("the step's SIP text");
    let message = CustomParser::new().parse(raw).expect("SIP");
    if matches!(message, SipMessage::Request(_)) {
        *call = said;
        call.forget_steps();
    }
    let from = if leg == "a" { ALICE } else { BOB };
    CallEvent::sip(message, from.parse().expect("an address"))
}

/// How `row` departs from its cost.
async fn departures(driver: &Driver, (leg, _, step, reach, cost): &Row) -> Vec<String> {
    let mut call = reach(driver);
    assert_eq!(call.call().state, CallModelState::Terminating);
    let (cap, call_ref) = (length(call.call()), call.call().call_ref.clone());
    let node = serving(call.call(), cap).await;
    let ctx = node.core.router_ctx();
    let before = call.call().message_count.unwrap_or(0);
    let (mut written, mut largest, mut ended, mut uncounted) = (Vec::new(), 0, None, false);
    for n in 0..SENT {
        let event = sent(&mut call, leg, step(), n);
        let logged = node.store.changelog().head();
        let mut res = resolve(ctx, &event, None);
        process(ctx, &event, *leg != "a", &mut res, None).await;
        if node.store.changelog().head() != logged {
            written.push(n);
        }
        tokio::time::sleep(SENT_AWAY).await;
        let Some(held) = ctx.state.resident(&call_ref) else {
            ended = Some(n);
            break;
        };
        largest = largest.max(length(&held));
        uncounted |= held.message_count != Some(before + n + 1);
    }
    let trips = node.metrics.cap_trips_of(Cap::RecordBytes);
    let as_stated = match cost {
        NoWrite => written.is_empty() && ended.is_none(),
        OneWrite => written == [0] && ended.is_none(),
        WritesToTheCap => ended.is_some() && trips == 1,
        Ends => ended == Some(0) && trips == 0,
    };
    let checks = [
        (as_stated, format!("{cost:?}: ended {ended:?}, {trips} trips, written {written:?}")),
        (largest <= 2 * cap, format!("a record of {largest} under a cap of {cap}")),
        (!uncounted, "a message is not counted".to_string()),
    ];
    checks.into_iter().filter(|(holds, _)| !holds).map(|(_, what)| what).collect()
}

#[tokio::test(start_paused = true)]
async fn no_message_on_a_call_going_away_writes_or_grows_its_record_without_a_bound() {
    let driver = Driver::new().with_config(|c| c.cdr.message_ring = 512);
    let mut found = Vec::new();
    for row in ROWS {
        let departs = departures(&driver, row).await;
        found.extend(departs.iter().map(|what| format!("{}: {what}", row.1)));
    }
    assert!(found.is_empty(), "{} rows:\n{}", found.len(), found.join("\n"));
}
