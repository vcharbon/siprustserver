//! A message the document states as it goes on the wire (`stated-lines`,
//! `raw-message`, `PCAP2TEST_PIVOT_V3.md` §11): the bytes that leave, what the
//! leg does next, the leg an answer reaches, and the silence a case states.
//!
//! The system side is a scripted agent. Each breach is the scripted caller's,
//! and the stated purpose of its test.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pivot_interpreter::{
    Booking, ClockMode, Dir, Failure, Lane, Outcome, RunConfig, Sut, UriComposer, VerdictStatus,
};
use pivot_schema::bundle::RecordedMessage;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, WaiverScope};
use serde_json::{json, Value};
use sip_message::sniff;

struct Composer;

impl UriComposer for Composer {
    fn compose(&self, _pos: &str, _form: Option<&str>, _is_ruri: bool) -> Option<String> {
        None
    }

    fn frozen(&self, value: &str, _kind: Option<&str>, _is_ruri: bool) -> String {
        value.to_string()
    }
}

struct Idle;

impl Sut for Idle {
    fn active_calls(&self) -> usize {
        0
    }

    fn observe(&self, name: &str) -> Result<Option<String>, String> {
        Err(format!("{name:?} is not an observable this lane publishes"))
    }
}

/// One caller, alice, on the legs a case names, against the agent `sys`.
struct Bench {
    h: Harness,
    alice: Agent,
    sys: Agent,
    dir: PathBuf,
}

impl Bench {
    async fn new(name: &str) -> Bench {
        let h = Harness::new(format!("pivot-as-sent-{name}"));
        let alice = h.agent("alice", "127.0.0.1:5166").await;
        let sys = h.agent("sys", "127.0.0.1:5193").await;
        let dir = std::env::temp_dir().join(format!("pivot-as-sent-{name}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("resources")).expect("the case directory");
        Bench { h, alice, sys, dir }
    }

    /// Store `bytes` as the resource `name` of the case.
    fn resource(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.dir.join("resources").join(name), bytes).expect("a resource");
    }

    /// Run `flow` over alice's `legs`, `extra` the document's further fields.
    async fn run(&self, legs: &[&str], flow: Vec<Value>, extra: Value) -> Outcome {
        let legs: Vec<Value> =
            legs.iter().map(|leg| json!({ "actor": "uac1", "dir": "out", "id": leg })).collect();
        let mut document = json!({
            "pivot_version": 3,
            "actors": [{ "endpoint": "ep-caller", "id": "uac1", "kind": "uac" }],
            "calls": [],
            "case": { "family": "transparent", "id": "as-sent", "lanes": { "upstream-demo": "ok" },
                      "origin": "authored", "title": "as sent", "variant": "repro" },
            "endpoints": [{ "binding": "dedicated", "id": "ep-caller",
                            "observed": "127.0.0.1:5060", "side": "peer" }],
            "identities": [],
            "legs": legs,
            "timing": { "expect_budget_ms": 10000, "settle_budget_ms": 60000 },
            "flow": flow,
        });
        let fields = document.as_object_mut().expect("an object");
        fields.extend(extra.as_object().expect("an object").clone());
        let postconditions = fields.entry("postconditions").or_insert_with(|| json!({}));
        postconditions["cdr"] = json!({ "absent": "the system side is a scripted agent" });
        let document = PivotV3::from_json(&document.to_string()).expect("the document parses");
        let report = pivot_schema::lint::lint(&document);
        assert!(!report.has_errors(), "{}", report.render());
        let config =
            RunConfig::new("upstream-demo", ClockMode::Virtual, self.sys.addr().to_string());
        let lane = Lane {
            agents: BTreeMap::from([("uac1".to_string(), self.alice.clone())]),
            route_target: self.sys.addr(),
            leg_route_targets: Default::default(),
            media: Booking::new("127.0.0.1", 40000),
            base_dir: self.dir.clone(),
            composer: &Composer,
            events: None,
            injector: None,
            tap: None,
            window: pivot_interpreter::Window::NONE,
            reader: std::sync::Arc::new(sip_message::CustomParser::built()),
        };
        pivot_interpreter::replay(document, config, lane, &Idle, &self.dir.join("bundle"))
            .await
            .expect("the run replays and leaves its bundle")
    }
}

fn step(id: &str, leg: &str, op: &str, after: (&str, u64), msg: Value) -> Value {
    let (from, ms) = after;
    let mut step = json!({
        "id": id, "leg": leg, "op": op, "msg": msg,
        "delay": { "compressible": false, "from": from, "ms": ms, "timer_linked": false },
    });
    if op == "expect" {
        step["check"] = json!("record");
    }
    step
}

/// The message a composed request outside any dialog states.
fn to_callee(method: &str, sys: &Agent) -> Value {
    json!({ "method": method,
            "ruri": { "frozen": format!("sip:callee@{}", sys.addr()) },
            "from": { "frozen": "sip:caller@pivot.invalid" },
            "to": { "frozen": "sip:callee@pivot.invalid" } })
}

fn raw(step: &str, name: &str) -> Value {
    json!({ "id": format!("raw-{step}"), "kind": "raw-message", "step": step,
            "ref": format!("resources/{name}") })
}

/// The datagram `leg` sent from `step`.
fn sent(outcome: &Outcome, leg: &str, step: &str) -> RecordedMessage {
    let legs = outcome.recording.legs();
    let of_step = |m: &&RecordedMessage| m.dir == Dir::Out && m.step.as_deref() == Some(step);
    legs[leg].iter().find(of_step).unwrap_or_else(|| panic!("{step} sent nothing")).clone()
}

fn assert_ok(outcome: &Outcome) {
    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
}

const RAW_INVITE: &[u8] = b"INVITE sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
    Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s1.via-branch}\r\n\
    Max-Forwards: 70\r\n\
    From: <sip:caller@pivot.invalid>;tag=${leg:A.local-tag}\r\n\
    To: <sip:callee@pivot.invalid>\r\n\
    Call-ID: ${leg:A.call-id}\r\n\
    CSeq: 41 INVITE\r\n\
    Contact: <sip:caller@${leg:A.local-hostport}>\r\n\
    X-Next: ${leg:A.cseq.next}\r\n\
    Content-Type: text/plain\r\n\
    Content-Length: ${step:s1.body-length}\r\n\r\n\
    from ${leg:A.local-hostport}";

/// The call a raw INVITE opens goes on as one the stack opened: its ACK and its
/// BYE carry the run's Call-ID and tag it stated, and number from the stated CSeq.
#[tokio::test(start_paused = true)]
async fn a_raw_invite_opens_the_call_the_stack_acknowledges_and_ends() {
    let bench = Bench::new("raw-invite").await;
    bench.resource("invite.sip", RAW_INVITE);
    let system = async {
        let mut uas = bench.sys.receive("INVITE").await;
        let invite = uas.request().clone();
        uas.respond(200, "OK").await;
        bench.sys.receive("ACK").await;
        let mut bye = bench.sys.receive("BYE").await;
        bye.respond(200, "OK").await;
        (invite, bye.request().clone())
    };
    let in_dialog = |mut step: Value| {
        step["in_dialog"] = json!(true);
        step
    };
    let mut ack = in_dialog(step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })));
    ack["confirms_dialog"] = json!(true);
    let ok = |of: &str| json!({ "status": 200, "cseq-method": of });
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), json!({ "method": "INVITE" })),
        step("s2", "A", "expect", ("step:s1", 0), ok("INVITE")),
        ack,
        in_dialog(step("s4", "A", "send", ("step:s3", 100), json!({ "method": "BYE" }))),
        in_dialog(step("s5", "A", "expect", ("step:s4", 0), ok("BYE"))),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("s1", "invite.sip")] }));
    let (outcome, (invite, bye)) = tokio::join!(run, system);

    assert_ok(&outcome);
    let body = format!("from {}", bench.alice.addr());
    assert_eq!(invite.body(), body.as_bytes());
    let wire = sent(&outcome, "A", "s1");
    assert_eq!(sniff::content_length(wire.wire()), Some(body.len() as u64));
    assert_eq!(sniff::header_value(wire.wire(), "X-Next").as_deref(), Some("1"));
    let branch = sniff::via_branch(wire.wire()).expect("a branch");
    assert!(branch.starts_with("z9hG4bK"), "{branch}");
    assert_ne!(sniff::via_branch(sent(&outcome, "A", "s4").wire()), Some(branch));
    let ack = sent(&outcome, "A", "s3");
    assert_eq!(sniff::call_id(ack.wire()).as_deref(), Some(invite.call_id().as_str()));
    assert_eq!(sniff::cseq_number(ack.wire()), Some(41));
    assert_eq!(bye.cseq().seq(), 42);
    assert_eq!(bye.from().tag(), invite.from().tag());
    assert!(invite.from().tag().is_some() && invite.call_id().as_str().starts_with("A-"));
    bench.h.finish().await;
}

/// Bytes that are no SIP leave exactly as stored, draw nothing for the stated
/// time, and teach the leg nothing: the OPTIONS behind them is its first.
#[tokio::test(start_paused = true)]
async fn bytes_that_are_no_sip_leave_as_stored_and_teach_the_leg_nothing() {
    let bench = Bench::new("no-sip").await;
    let junk = b"\x00\xff\xfe INVITE\r\nnot: sip\r\n\r\n\x80";
    bench.resource("junk.bin", junk);
    let system = async {
        let _ = bench.sys.recv_any().await;
        let mut options = bench.sys.receive("OPTIONS").await;
        options.respond(200, "OK").await;
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), json!({ "method": "INVITE" })),
        step("s2", "A", "send", ("step:s1", 2000), to_callee("OPTIONS", &bench.sys)),
        step(
            "s3",
            "A",
            "expect",
            ("step:s2", 0),
            json!({ "status": 200, "cseq-method": "OPTIONS" }),
        ),
    ];
    let run = bench.run(
        &["A"],
        flow,
        json!({ "deviations": [raw("s1", "junk.bin")], "postconditions": { "silent_ms": 1000 } }),
    );
    let (outcome, ()) = tokio::join!(run, system);

    assert_ok(&outcome);
    let datagram = sent(&outcome, "A", "s1");
    assert_eq!(datagram.wire(), junk);
    let note = datagram.note.as_deref().unwrap_or_default();
    assert!(note.contains("learns nothing"), "{note:?}");
    assert_eq!(sniff::cseq_number(sent(&outcome, "A", "s2").wire()), Some(1));
    bench.h.finish().await;
}

/// The stated lines stand where the stack's stood, the omitted one is gone, and
/// every other byte is the stack's.
#[tokio::test(start_paused = true)]
async fn stated_lines_replace_the_stack_s_and_leave_the_rest() {
    let bench = Bench::new("lines").await;
    let flow = vec![step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys))];
    let deviations = json!([{
        "id": "d1", "kind": "stated-lines", "step": "s1",
        "lines": [
            { "name": "start-line", "value": "OPTIONS sip:callee@pivot.invalid SIP/2.0" },
            { "name": "v", "value": "SIP/2.0/UDP 192.0.2.7:5060;branch=${step:s1.via-branch}x" },
            { "name": "Content-Length", "value": "999" }
        ],
        "omit": ["Call-ID"]
    }]);
    let outcome = bench
        .run(
            &["A"],
            flow,
            json!({ "deviations": deviations, "postconditions": { "silent_ms": 5000 } }),
        )
        .await;

    assert_ok(&outcome);
    let text = String::from_utf8(sent(&outcome, "A", "s1").wire().to_vec()).expect("text");
    let rows: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(rows[0], "OPTIONS sip:callee@pivot.invalid SIP/2.0");
    assert!(
        rows[1].starts_with("v: SIP/2.0/UDP 192.0.2.7:5060;branch=z9hG4bK-A-")
            && rows[1].ends_with('x'),
        "{text}"
    );
    assert!(text.contains("\r\nContent-Length: 999\r\n"), "{text}");
    assert!(!text.contains("Call-ID"), "{text}");
    assert!(text.contains("\r\nCSeq: 1 OPTIONS\r\n"), "{text}");
    bench.h.finish().await;
}

/// A BYE for a dialog nobody holds draws its 481 on the leg that sent it, by
/// its branch, while another leg of the same party has its own exchange.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_stray_request_reaches_the_leg_that_sent_it() {
    let bench = Bench::new("stray").await;
    bench.sys.hold_no_dialogs();
    bench.resource("bye.sip", &stray_bye("stray@pivot.invalid"));
    let system = async {
        let mut options = bench.sys.receive("OPTIONS").await;
        let mut bye = bench.sys.receive("BYE").await;
        bye.respond(481, "Call/Transaction Does Not Exist").await;
        options.respond(200, "OK").await;
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys)),
        step("s2", "B", "send", ("step:s1", 10), json!({ "method": "BYE" })),
        step("s3", "B", "expect", ("step:s2", 0), json!({ "status": 481, "cseq-method": "BYE" })),
        step(
            "s4",
            "A",
            "expect",
            ("step:s1", 0),
            json!({ "status": 200, "cseq-method": "OPTIONS" }),
        ),
    ];
    let run = bench.run(&["A", "B"], flow, json!({ "deviations": [raw("s2", "bye.sip")] }));
    let (outcome, ()) = tokio::join!(run, system);

    assert_ok(&outcome);
    bench.h.finish().await;
}

fn stray_bye(call_id: &str) -> Vec<u8> {
    format!(
        "BYE sip:callee@${{leg:B.remote-hostport}} SIP/2.0\r\n\
         Via: SIP/2.0/UDP ${{leg:B.local-hostport}};branch=${{step:s2.via-branch}}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:caller@pivot.invalid>;tag=stray\r\n\
         To: <sip:callee@pivot.invalid>;tag=nobody\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 7 BYE\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// An arrival two legs may claim is refused by name: leg B wrote leg A's
/// Call-ID, and a request under it names neither.
#[tokio::test(start_paused = true)]
async fn an_arrival_that_fits_two_legs_is_refused_by_name() {
    let bench = Bench::new("two-legs").await;
    for rule in ["mid-dialog-tags", "unknown-dialog-481"] {
        let why = "the caller writes one Call-ID on two legs, so what rides it is nobody's";
        bench.h.waive(WaiverScope::rule(rule, why).on_party("alice"));
    }
    bench.sys.hold_no_dialogs();
    bench.resource("bye.sip", &stray_bye("${leg:A.call-id}"));
    let system = async {
        let mut options = bench.sys.receive("OPTIONS").await;
        options.respond(200, "OK").await;
        let mut bye = bench.sys.receive("BYE").await;
        bye.respond(481, "Call/Transaction Does Not Exist").await;
        let call_id = bye.request().call_id().to_string();
        let info = format!(
            "INFO sip:caller@{alice} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {sys};branch=z9hG4bK-sys-1\r\nMax-Forwards: 70\r\n\
             From: <sip:callee@pivot.invalid>;tag=nobody\r\n\
             To: <sip:caller@pivot.invalid>;tag=stray\r\n\
             Call-ID: {call_id}\r\nCSeq: 1 INFO\r\nContent-Length: 0\r\n\r\n",
            alice = bench.alice.addr(),
            sys = bench.sys.addr(),
        );
        bench.sys.try_send_datagram(info.as_bytes(), bench.alice.addr()).await.expect("sent");
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys)),
        step(
            "s4",
            "A",
            "expect",
            ("step:s1", 0),
            json!({ "status": 200, "cseq-method": "OPTIONS" }),
        ),
        step("s2", "B", "send", ("step:s4", 10), json!({ "method": "BYE" })),
        step("s3", "B", "expect", ("step:s2", 0), json!({ "status": 481, "cseq-method": "BYE" })),
        step("s5", "A", "send", ("step:s3", 1000), to_callee("OPTIONS", &bench.sys)),
    ];
    let run = bench.run(&["A", "B"], flow, json!({ "deviations": [raw("s2", "bye.sip")] }));
    let (outcome, ()) = tokio::join!(run, system);

    assert!(
        outcome.verdict.failures.iter().any(|f| matches!(f,
            Failure::UnexpectedDatagram { detail: Some(detail), .. }
                if detail.contains("fits legs A and B"))),
        "{:#?}",
        outcome.verdict.failures
    );
    bench.h.finish().await;
}

/// A raw ACK of a refusal, composed out of the INVITE's own branch and CSeq.
#[tokio::test(start_paused = true)]
async fn a_raw_ack_names_the_transaction_of_the_invite_before_it() {
    let bench = Bench::new("raw-ack").await;
    bench.resource(
        "ack.sip",
        b"ACK sip:callee@pivot.invalid SIP/2.0\r\n\
          Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s1.via-branch}\r\n\
          Max-Forwards: 70\r\n\
          From: ${step:s1.header.From}\r\n\
          To: ${step:s2.header.To}\r\n\
          Call-ID: ${leg:A.call-id}\r\n\
          CSeq: ${step:s1.cseq} ACK\r\n\
          Content-Length: 0\r\n\r\n",
    );
    let system = async {
        let mut uas = bench.sys.receive("INVITE").await;
        uas.respond(486, "Busy Here").await;
        uas.expect_ack().await;
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step(
            "s2",
            "A",
            "expect",
            ("step:s1", 0),
            json!({ "status": 486, "cseq-method": "INVITE" }),
        ),
        step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })),
    ];
    let run = bench.run(
        &["A"],
        flow,
        json!({ "deviations": [raw("s3", "ack.sip")], "postconditions": { "silent_ms": 1000 } }),
    );
    let (outcome, ()) = tokio::join!(run, system);

    assert_ok(&outcome);
    let acks = outcome.recording.legs()["A"]
        .iter()
        .filter(|m| sniff::req_method(m.wire()).as_deref() == Some("ACK"))
        .count();
    assert_eq!(acks, 1, "the scripted ACK is the only one");
    bench.h.finish().await;
}

/// A stated INVITE that nothing answers passes only where the document states
/// the silence, one its leg cannot read included, and that statement covers no
/// INVITE the stack composed.
#[tokio::test(start_paused = true)]
async fn a_stated_silence_covers_the_invites_a_deviation_stated_alone() {
    let raw_one = || step("s1", "A", "send", ("trigger", 0), json!({ "method": "INVITE" }));
    let deviations = json!([raw("s1", "invite.sip")]);
    let stated = json!({ "deviations": deviations, "postconditions": { "silent_ms": 40000 } });
    let unstated = json!({ "deviations": deviations });

    let mut failed = Vec::new();
    for (name, beside, extra) in
        [("silent", false, &stated), ("unstated", false, &unstated), ("beside", true, &stated)]
    {
        let bench = Bench::new(name).await;
        bench.resource("invite.sip", RAW_INVITE);
        let composed = step("s2", "B", "send", ("step:s1", 0), to_callee("INVITE", &bench.sys));
        let flow = [raw_one()].into_iter().chain(beside.then_some(composed)).collect();
        let legs: &[&str] = if beside { &["A", "B"] } else { &["A"] };
        let outcome = bench.run(legs, flow, extra.clone()).await;
        let legs: Vec<String> = outcome
            .verdict
            .failures
            .into_iter()
            .map(|f| match f {
                Failure::InviteUnanswered { leg, .. } => leg,
                other => panic!("{name}: {other:#?}"),
            })
            .collect();
        failed.push(legs.join(" "));
        bench.h.finish().await;
    }
    assert_eq!(failed, ["", "A", "B"]);
}

#[tokio::test(start_paused = true)]
async fn an_unread_invite_that_draws_nothing_keeps_a_stated_silence() {
    let bench = unread_bench("unread-silent").await;
    let flow = vec![step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys))];
    let extra =
        json!({ "deviations": [unread_invite()], "postconditions": { "silent_ms": 40000 } });
    assert_ok(&bench.run(&["A"], flow, extra).await);
    bench.h.finish().await;
}

/// A request the system sends on the dialog a raw INVITE opened is taken by the
/// step that expects it, and answered by the leg's stack.
#[tokio::test(start_paused = true)]
async fn the_system_ends_the_call_a_raw_invite_opened() {
    let bench = Bench::new("system-bye").await;
    bench.resource("invite.sip", RAW_INVITE);
    let system = async {
        let mut uas = bench.sys.receive("INVITE").await;
        uas.respond(200, "OK").await;
        bench.sys.receive("ACK").await;
        uas.dialog().bye().await.expect(200).await;
    };
    let in_dialog = |mut step: Value| {
        step["in_dialog"] = json!(true);
        step
    };
    let mut ack = in_dialog(step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })));
    ack["confirms_dialog"] = json!(true);
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), json!({ "method": "INVITE" })),
        step(
            "s2",
            "A",
            "expect",
            ("step:s1", 0),
            json!({ "status": 200, "cseq-method": "INVITE" }),
        ),
        ack,
        in_dialog(step("s4", "A", "expect", ("step:s3", 0), json!({ "method": "BYE" }))),
        in_dialog(step(
            "s5",
            "A",
            "send",
            ("step:s4", 0),
            json!({ "status": 200, "cseq-method": "BYE" }),
        )),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("s1", "invite.sip")] }));
    let (outcome, ()) = tokio::join!(run, system);
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// Alice's INVITE without a From, on a branch of its own.
fn unread_invite() -> Value {
    let via = "SIP/2.0/UDP ${leg:A.local-hostport};branch=z9hG4bK-unread";
    json!({ "id": "d1", "kind": "stated-lines", "step": "s1", "omit": ["From"],
            "lines": [{ "name": "Via", "value": via }] })
}

/// A bench whose system refuses [`unread_invite`], under a Call-ID of its own.
async fn unread_bench(name: &str) -> Bench {
    let bench = Bench::new(name).await;
    let why = "the caller's INVITE without a From is the deviation under test";
    bench.h.waive(WaiverScope::rule("from-tag-presence", why).on_party("alice"));
    bench
}

async fn refuse_unread(bench: &Bench) {
    assert!(bench.sys.recv_any().await.is_err(), "no SIP message this side reads");
    let refusal = format!(
        "SIP/2.0 400 Missing From\r\n\
         Via: SIP/2.0/UDP {};branch=z9hG4bK-unread\r\n\
         From: <sip:unknown@pivot.invalid>;tag=none\r\n\
         To: <sip:callee@pivot.invalid>;tag=refused\r\n\
         Call-ID: unknown@pivot.invalid\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
        bench.alice.addr()
    );
    let to = bench.alice.addr();
    bench.sys.try_send_datagram(refusal.as_bytes(), to).await.expect("sent");
}

/// An INVITE its own leg cannot read, refused: the refusal reaches the leg by
/// its branch, and the ACK is the one the document states.
#[tokio::test(start_paused = true)]
async fn the_refusal_of_an_invite_the_leg_cannot_read_is_taken_and_acknowledged_raw() {
    let bench = unread_bench("unread-invite").await;
    bench.resource(
        "ack.sip",
        b"ACK sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
          Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s1.via-branch}\r\n\
          Max-Forwards: 70\r\n\
          From: ${step:s2.header.From}\r\n\
          To: ${step:s2.header.To}\r\n\
          Call-ID: ${step:s2.header.Call-ID}\r\n\
          CSeq: ${step:s2.cseq} ACK\r\n\
          Content-Length: 0\r\n\r\n",
    );
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step(
            "s2",
            "A",
            "expect",
            ("step:s1", 0),
            json!({ "status": 400, "cseq-method": "INVITE" }),
        ),
        step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })),
    ];
    let run =
        bench.run(&["A"], flow, json!({ "deviations": [unread_invite(), raw("s3", "ack.sip")] }));
    let (outcome, ()) = tokio::join!(run, refuse_unread(&bench));
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// The same refusal where no step awaits it: the run fails by it, and ends.
#[tokio::test(start_paused = true)]
async fn an_unscripted_refusal_of_an_unread_invite_fails_the_run() {
    let bench = unread_bench("unread-late").await;
    let flow = vec![step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys))];
    let extra = json!({ "deviations": [unread_invite()], "postconditions": { "silent_ms": 1000 } });
    let run = bench.run(&["A"], flow, extra);
    let (outcome, ()) = tokio::join!(run, refuse_unread(&bench));
    let is_late = |f: &Failure| matches!(f, Failure::DatagramAfterFlow { leg, .. } if leg == "A");
    assert!(outcome.verdict.failures.iter().any(is_late), "{:#?}", outcome.verdict.failures);
    bench.h.finish().await;
}

/// Anything that arrives breaks a stated silence, the final of a BYE the settle
/// takes for granted where no silence is stated included.
#[tokio::test(start_paused = true)]
async fn an_arrival_breaks_a_stated_silence() {
    let mut late = Vec::new();
    for (name, postconditions) in
        [("broken", json!({ "silent_ms": 1000 })), ("no-silence", json!({}))]
    {
        let bench = Bench::new(name).await;
        bench.sys.hold_no_dialogs();
        bench.resource("bye.sip", &stray_bye("stray@pivot.invalid"));
        let system = async {
            let mut bye = bench.sys.receive("BYE").await;
            bye.respond(481, "Call/Transaction Does Not Exist").await;
        };
        let flow = vec![step("s2", "B", "send", ("trigger", 0), json!({ "method": "BYE" }))];
        let deviations = json!([raw("s2", "bye.sip")]);
        let extra = json!({ "deviations": deviations, "postconditions": postconditions });
        let (outcome, ()) = tokio::join!(bench.run(&["B"], flow, extra), system);
        let is_late = |f: &Failure| matches!(f, Failure::DatagramAfterFlow { .. });
        late.push(outcome.verdict.failures.iter().any(is_late));
        bench.h.finish().await;
    }
    assert_eq!(late, [true, false]);
}

/// A message the deviation cannot make is refused by name and never sent.
#[tokio::test(start_paused = true)]
async fn what_a_deviation_cannot_state_is_refused_before_the_wire() {
    let bench = Bench::new("refused").await;
    bench.resource("invite.sip", RAW_INVITE);
    bench.resource("unknown.sip", b"INVITE ${step:s1.cseq} SIP/2.0\r\n\r\n");
    let options = || step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys));
    let bare = |method: &str| step("s1", "A", "send", ("trigger", 0), json!({ "method": method }));
    let omit = json!({ "id": "d1", "kind": "stated-lines", "step": "s1", "omit": ["Route"] });
    for (send, deviation, why) in [
        (options(), omit, "no Route"),
        (bare("BYE"), raw("s1", "invite.sip"), "where the step states"),
        (bare("INVITE"), raw("s1", "unknown.sip"), "has not run"),
        (bare("INVITE"), raw("s1", "absent.sip"), "absent.sip"),
    ] {
        let outcome = bench.run(&["A"], vec![send], json!({ "deviations": [deviation] })).await;
        assert!(
            outcome.verdict.failures.iter().any(|f| matches!(f,
                Failure::DeviationUnimplemented { reason, .. } if reason.contains(why))),
            "{why}: {:#?}",
            outcome.verdict.failures
        );
        assert!(outcome.recording.is_empty(), "{why}: something left");
    }
    bench.h.finish().await;
}
