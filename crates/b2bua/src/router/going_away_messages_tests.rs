//! Every kind of message a peer may send on a call going away, each sent over
//! and over: what it writes on the stream the calls beside it are replicated
//! on, and what bounds it (ADR-0057 §4). Whatever the message, no record the
//! call leaves is past twice the record-size cap, each message counts in the
//! window whose limits, doubled, end the call, and one that neither writes nor
//! changes the call moves no counter of its version.

use std::time::Duration;

use b2bua_core::turn_driver::{Driver, Session, Step, ALICE, BOB, CALL_ID};
use b2bua_sdk::event::CallEvent;
use call::helpers::same_state;
use call::{Call, CallModelState, MsgpackCodec};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::process::process;
use super::resolve::resolve;
use super::test_support::{heard, node_on, Node};
use crate::config::{B2buaConfig, Cap};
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

/// His transfer refused, then alice hung up: his BYE waits behind his NOTIFY.
fn his_bye_behind_a_notify(driver: &Driver) -> Session<'_> {
    let mut call = driver.dial();
    let payload = serde_json::json!({"code": 403, "reason": "Forbidden"});
    call.run([
        Step::Answers("b-1", 200),
        Step::AliceAcks,
        Step::Sends("b-1", Method::Refer),
        Step::ReferAnswers { outcome: "reject", payload },
        Step::Sends("a", Method::Bye),
    ]);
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
    (
        "b-1",
        "the CANCEL's 200",
        || Step::AnswersLast("b-1", Method::Cancel, 200),
        cancelled,
        NoWrite,
    ),
    ("b-1", "his 487", || Step::Answers("b-1", 487), cancelled, Ends),
    ("b-1", "his 486 past the CANCEL", || Step::Answers("b-1", 486), cancelled, Ends),
    ("b-1", "his 487 to a taken INVITE", || Step::Answers("b-1", 487), she_hung_up, NoWrite),
    ("b-1", "his BYE's 200", || Step::AnswersLast("b-1", Method::Bye, 200), she_hung_up, Ends),
    ("b-1", "his BYE's 481", || Step::AnswersLast("b-1", Method::Bye, 481), she_hung_up, Ends),
    ("a", "her BYE's 200", || Step::AnswersLast("a", Method::Bye, 200), he_hung_up, Ends),
    (
        "b-1",
        "the NOTIFY's 200",
        || Step::AnswersLast("b-1", Method::Notify, 200),
        his_bye_behind_a_notify,
        OneWrite,
    ),
    ("b-1", "his INFO past his BYE", || Step::Sends("b-1", Method::Info), she_hung_up, NoWrite),
    ("b-1", "his re-INVITE", || Step::Sends("b-1", Method::Invite), she_hung_up, NoWrite),
    ("b-1", "his BYE crossing", || Step::Sends("b-1", Method::Bye), she_hung_up, Ends),
    ("b-1", "his INFO past the CANCEL", || Step::Sends("b-1", Method::Info), cancelled, NoWrite),
    (
        "b-1",
        "his INFO behind his NOTIFY",
        || Step::Sends("b-1", Method::Info),
        his_bye_behind_a_notify,
        NoWrite,
    ),
    ("a", "her ACK, her BYE behind it", || Step::AliceAcks, her_bye_held, OneWrite),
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
async fn serving(net: &SimulatedSignalingNetwork, call: &Call, cap: u64) -> Node {
    let tune = |c: &mut B2buaConfig| {
        c.cdr.message_ring = 512;
        c.caps.record_bytes = cap;
        c.max_messages_per_call = 10_000;
        c.max_events_per_call = 10_000;
    };
    let node = node_on(net, "w0", tune, Vec::new()).await;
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
    let node = serving(&SimulatedSignalingNetwork::new(1), call.call(), cap).await;
    let ctx = node.core.router_ctx();
    let version = || ctx.state.topology(&call_ref).map(|t| (t.vector(), t.stamp()));
    let mut restated = Vec::new();
    let before = call.call().message_count.unwrap_or(0);
    let (mut written, mut largest, mut ended, mut uncounted) = (Vec::new(), 0, None, false);
    for n in 0..SENT {
        let event = sent(&mut call, leg, step(), n);
        let (logged, stated) = (node.store.changelog().head(), version());
        let held = ctx.state.resident(&call_ref).expect("the call");
        let mut res = resolve(ctx, &event, None);
        process(ctx, &event, *leg != "a", &mut res, None).await;
        if node.store.changelog().head() != logged {
            written.push(n);
        } else if version() != stated
            && ctx.state.resident(&call_ref).is_some_and(|now| same_state(&held, &now))
        {
            restated.push(n);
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
        (restated.is_empty(), format!("nothing changed, yet a new version: {restated:?}")),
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

/// Her ACK of the 2xx reaches a call whose record a flood of hers left no room
/// on: the BYE that waited for it leaves once, and its record, no longer
/// holding that BYE, is not past the cap.
#[tokio::test(start_paused = true)]
async fn her_bye_leaves_on_her_ack_whatever_a_flood_left_on_the_record() {
    let driver = Driver::new().with_config(|c| c.cdr.message_ring = 512);
    for flood in [0, SENT] {
        let mut call = her_bye_held(&driver);
        let cap = length(call.call());
        let net = SimulatedSignalingNetwork::new(1);
        let her = net.bind_udp(BindUdpOpts::new(ALICE.parse().expect("an address"), 64));
        let her = her.await.expect("her address");
        let node = serving(&net, call.call(), cap).await;
        let ctx = node.core.router_ctx();
        let mut events: Vec<CallEvent> =
            (0..flood).map(|n| sent(&mut call, "a", Step::Sends("a", Method::Info), n)).collect();
        events.push(sent(&mut call, "a", Step::AliceAcks, flood));
        let mut lines = Vec::new();
        for event in events {
            let mut res = resolve(ctx, &event, None);
            process(ctx, &event, false, &mut res, None).await;
            lines.extend(heard(&*her, SENT_AWAY).await);
        }
        let byes = lines.iter().filter(|line| line.starts_with("BYE ")).count();
        assert_eq!(byes, 1, "behind {flood} INFOs: {lines:?}");
        assert_eq!(node.metrics.cap_trips_of(Cap::RecordBytes), 0, "behind {flood} INFOs");
        let held = ctx.state.resident(&call.call().call_ref).expect("her BYE is unanswered");
        assert_eq!(held.a_leg.messages.dropped > 0, flood > 0, "the flood filled the record");
    }
}
