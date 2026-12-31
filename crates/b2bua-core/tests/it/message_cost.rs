//! What the largest message of each shape costs a turn, whatever flow it
//! rides: the work grows with the message, never with a product of two of its
//! parts, and what the turn sends stays within a multiple of what it took. A
//! call that broke either could hold its worker from the calls beside it.
//!
//! Each [`Shape`] is played in each [`Flow`], and each [`Holding`] is what a
//! peer has a call hold before one message more. A shape past the bound on a
//! session description (ADR-0001) runs at the bound: 2·n is its largest.
//! Work is instructions retired, counted past what the flow's own message
//! retires; the components are held apart in `sip-message`'s `scaling` tests.

use b2bua_core::config::{SdpCrossing, SdpForm, SdpFormPolicy};
use b2bua_core::decision::default_platform_features;
use b2bua_core::turn_driver::{Dialling, Driver, Session, Step, SDP};
use call::features::{Relay18xMessages, RelayFirst18xStrategy, RelayFirst18xTo180Feature};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

/// The m-lines a description may state, halved: a shape's `n`.
const SECTIONS: usize = 32;
/// The bytes a line of a description may state, halved.
const LINE: usize = 1_000;
/// The header lines a message may state beside its flow's own, halved.
const LINES: usize = 40;
/// Entries of one header list, halved.
const ENTRIES: usize = 200;

/// Forks of one INVITE, halved: under the cap on a leg's dialogs (ADR-0057).
const FORKS: usize = 48;
/// Messages of one peer before the call ends on its limit, halved.
const ROUNDS: usize = 90;

/// The most a message twice the size may cost: twice, with an eighth of slack.
/// A cost that grows as a product of two parts reads 4. The rows of reliable
/// rings hold such a product, a PRACK finding its dialog and its provisional
/// among those the call holds: a sixth of the turn at 2·n, which is the most
/// the caps on dialogs and on messages let a call hold (ADR-0057).
const GROWTH: f64 = 2.25;
/// The most bytes a turn sends for each byte the call's peers sent it, past
/// what the flow's own message has it send.
const AMPLIFIED: usize = 3;

/// What a message states beside its flow's own lines: header lines, and the
/// body in place of the flow's.
#[derive(Clone, Default)]
struct Stated {
    lines: String,
    body: Option<(&'static str, String)>,
}

/// A message shape, grown by `n`.
struct Shape {
    name: &'static str,
    n: usize,
    stated: fn(usize) -> Stated,
}

const fn shape(name: &'static str, n: usize, stated: fn(usize) -> Stated) -> Shape {
    Shape { name, n, stated }
}

const SHAPES: &[Shape] = &[
    shape("media sections", SECTIONS, |n| described("", &sections(n, ""))),
    shape("session attributes over as many sections", SECTIONS, |n| {
        described(&listed(n, |k| format!("a=x-attr-{k}:{k}\r\n")), &sections(n, ""))
    }),
    shape("session bandwidths over as many sections", SECTIONS, |n| {
        described(&listed(n, |k| format!("b=X-{k}:{k}\r\n")), &sections(n, ""))
    }),
    shape("a long direction line over many sections", SECTIONS, |n| directed(n, &sections(n, ""))),
    shape("a long connection line over rejected sections", SECTIONS, |n| {
        let connection = format!("c=IN IP4 192.0.2.1{}\r\n", " x".repeat(n * LINE / SECTIONS / 2));
        described(&connection, &sections(n, "").replace(" 20000 ", " 0 "))
    }),
    shape("one rtpmap repeated", 400, |n| {
        described("", &sections(1, &"a=rtpmap:96 opus/48000/2\r\n".repeat(n)))
    }),
    shape("many formats, each mapped", 200, |n| {
        let formats = listed(n, |k| format!(" {k}"));
        let maps = listed(n, |k| format!("a=rtpmap:{k} codec-{k}/8000\r\n"));
        described("", &format!("m=audio 20000 RTP/AVP{formats}\r\n{maps}"))
    }),
    shape("one format repeated on its line", 320, |n| {
        let maps = "a=rtpmap:96 opus/48000/2\r\n";
        described("", &format!("m=audio 20000 RTP/AVP 0{}\r\n{maps}", " 96".repeat(n)))
    }),
    shape("Accept entries", ENTRIES, |n| list("Accept", n, |k| format!("text/x-{k}"))),
    shape("Allow entries", ENTRIES, |n| list("Allow", n, |k| format!("METHOD{k}"))),
    shape("Supported entries", ENTRIES, |n| list("Supported", n, |k| format!("option{k}"))),
    shape("Record-Route entries", ENTRIES, |n| {
        list("Record-Route", n, |k| format!("<sip:p{k}.example.com;lr>"))
    }),
    shape("Via entries", ENTRIES, |n| {
        list("Via", n, |k| format!("SIP/2.0/UDP 192.0.2.9:{};branch=z9hG4bK-{k}", 1024 + k))
    }),
    shape("Contact parameters", ENTRIES, |n| Stated {
        lines: format!("Contact: <sip:x@192.0.2.9>{}\r\n", listed(n, |k| format!(";p{k}={k}"))),
        body: None,
    }),
    shape("Contact URI parameters", ENTRIES, |n| Stated {
        lines: format!("Contact: <sip:x@192.0.2.9{}>\r\n", listed(n, |k| format!(";p{k}={k}"))),
        body: None,
    }),
    shape("History-Info entries", ENTRIES, |n| {
        list("History-Info", n, |k| format!("<sip:user{k}@example.com>;index=1.{k}"))
    }),
    shape("Reason entries", ENTRIES, |n| list("Reason", n, |k| format!("X-{k};cause={k}"))),
    shape("extension lines", LINES, |n| Stated {
        lines: listed(n, |k| format!("X-Extension-{k}: {k}\r\n")),
        body: None,
    }),
    shape("lines describing the body", LINES, |n| Stated {
        lines: listed(n, |k| format!("Content-Extension-{k}: {k}\r\n")),
        body: Some(("application/sdp", SDP.to_string())),
    }),
    shape("small parts", 100, |n| {
        let part =
            |ctype: &str, text: &str| format!("--part\r\nContent-Type: {ctype}\r\n\r\n{text}\r\n");
        let texts = listed(n, |k| part("text/plain", &k.to_string()));
        let body = format!("{}{texts}--part--\r\n", part("application/sdp", SDP));
        Stated { lines: String::new(), body: Some(("multipart/mixed;boundary=part", body)) }
    }),
];

/// `n` items, one after the other.
fn listed(n: usize, item: impl Fn(usize) -> String) -> String {
    (0..n).map(item).collect()
}

/// `n` entries of the list header `name`, on one line.
fn list(name: &str, n: usize, entry: impl Fn(usize) -> String) -> Stated {
    let entries: Vec<String> = (0..n).map(entry).collect();
    Stated { lines: format!("{name}: {}\r\n", entries.join(", ")), body: None }
}

/// `n` media sections, each with `lines`.
fn sections(n: usize, lines: &str) -> String {
    format!("m=audio 20000 RTP/AVP 0 96\r\n{lines}").repeat(n)
}

/// A session description of `session` lines and `media` sections.
fn described(session: &str, media: &str) -> Stated {
    let connection = if session.starts_with("c=") { "" } else { "c=IN IP4 192.0.2.1\r\n" };
    let (bandwidth, attributes) =
        if session.starts_with("a=") { ("", session) } else { (session, "") };
    let sdp = format!(
        "v=0\r\no=x 7 7 IN IP4 192.0.2.1\r\ns=-\r\n{connection}{bandwidth}t=0 0\r\n{attributes}{media}"
    );
    Stated { lines: String::new(), body: Some(("application/sdp", sdp)) }
}

/// The message `raw` as it states `stated` too, its length declared; a Contact
/// or a body stated is in place of its own (RFC 3261 §8.1.1.8).
fn stating(raw: &[u8], stated: &Stated) -> Vec<u8> {
    let raw = String::from_utf8(raw.to_vec()).expect("the driver writes text");
    let (head, body) = raw.split_once("\r\n\r\n").expect("a head and a body");
    let kept_beside = |line: &&str| {
        let gives_way = |name: &str, given: bool| given && line.starts_with(name);
        !(gives_way("Content-Length:", true)
            || gives_way("Content-Type:", stated.body.is_some())
            || gives_way("Contact:", stated.lines.starts_with("Contact:")))
    };
    let kept: String = head.split("\r\n").filter(kept_beside).map(|l| format!("{l}\r\n")).collect();
    let (ctype, body) = match &stated.body {
        Some((ctype, body)) => (format!("Content-Type: {ctype}\r\n"), body.as_str()),
        None => (String::new(), body),
    };
    let length = body.len();
    let lines = &stated.lines;
    format!("{kept}{lines}{ctype}Content-Length: {length}\r\n\r\n{body}").into_bytes()
}

/// How the message reaches the call: the state `before` lands and the step it
/// is, alice's own INVITE without one; `draws` as [`Holding::draws`].
struct Flow {
    name: &'static str,
    driver: fn() -> Driver,
    before: fn(&mut Session<'_>),
    step: Option<Step>,
    draws: &'static [&'static str],
}

const fn flow(
    name: &'static str,
    driver: fn() -> Driver,
    before: fn(&mut Session<'_>),
    step: Option<Step>,
    draws: &'static [&'static str],
) -> Flow {
    Flow { name, driver, before, step, draws }
}

/// A driver masking bob's early media from alice under `strategy`.
fn masking(strategy: RelayFirst18xStrategy) -> Driver {
    Driver::new().with_route(|route| {
        route.features.relay_first_18x_to_180 =
            Some(RelayFirst18xTo180Feature { strategy, messages: Relay18xMessages::All });
    })
}

fn fake_prack() -> Driver {
    masking(RelayFirst18xStrategy::FakePrack)
}

fn nothing(_: &mut Session<'_>) {}

fn ringing(call: &mut Session<'_>) {
    call.run([Step::Answers("b-1", 180)]);
}

fn bridged(call: &mut Session<'_>) {
    call.run([Step::Answers("b-1", 180), Step::Answers("b-1", 200), Step::AliceAcks]);
}

fn reoffered(call: &mut Session<'_>) {
    bridged(call);
    call.run([Step::Sends("a", Method::Invite)]);
}

fn masked(call: &mut Session<'_>) {
    call.run([Step::AnswersReliably("b-1", 183)]);
}

const FLOWS: &[Flow] = &[
    flow("INVITE", Driver::new, nothing, None, &["INVITE"]),
    flow("180", Driver::new, nothing, Some(Step::Answers("b-1", 180)), &["180"]),
    flow(
        "reliable 183",
        Driver::new,
        nothing,
        Some(Step::AnswersReliably("b-1", 183)),
        &["183", "PRACK"],
    ),
    flow("2xx", Driver::new, ringing, Some(Step::Answers("b-1", 200)), &["200"]),
    flow("a fork's 2xx", Driver::new, ringing, Some(Step::ForkAnswers("fork", 200)), &["200"]),
    flow("re-INVITE", Driver::new, bridged, Some(Step::Sends("a", Method::Invite)), &["INVITE"]),
    flow("UPDATE", Driver::new, bridged, Some(Step::Sends("b-1", Method::Update)), &["UPDATE"]),
    flow(
        "2xx to a re-INVITE",
        Driver::new,
        reoffered,
        Some(Step::AnswersSent("b-1", 200)),
        &["200"],
    ),
    flow("INFO", Driver::new, bridged, Some(Step::Sends("a", Method::Info)), &["INFO"]),
    flow("BYE", Driver::new, bridged, Some(Step::Sends("b-1", Method::Bye)), &["BYE", "200"]),
    flow(
        "183 PRACKed for alice",
        fake_prack,
        nothing,
        Some(Step::AnswersReliably("b-1", 183)),
        &["180", "PRACK"],
    ),
    flow(
        "UPDATE answered for alice",
        fake_prack,
        masked,
        Some(Step::Sends("b-1", Method::Update)),
        &["200"],
    ),
    flow("2xx behind a masked 183", fake_prack, masked, Some(Step::Answers("b-1", 200)), &["200"]),
];

/// A message ready to be taken, the bytes heard with it, the kinds of message
/// taking it draws, and what taking it sends.
struct Play {
    drawn: Vec<String>,
    taken: usize,
    take: Box<dyn Fn() -> usize>,
}

/// Each message the turns of `call` sent, on every leg.
fn wires(call: &Session<'_>) -> Vec<Vec<u8>> {
    let callees = call.call().b_legs.iter().map(|leg| leg.leg_id.as_str());
    let legs: Vec<&str> = std::iter::once("a").chain(callees).collect();
    call.turns().flat_map(|turn| legs.iter().flat_map(|leg| turn.wire_to(leg))).collect()
}

/// The bytes the turns of `call` sent.
fn sent(call: &Session<'_>) -> usize {
    wires(call).iter().map(Vec::len).sum()
}

/// The method or the status of `wire`.
fn kind(wire: &[u8]) -> String {
    let text = String::from_utf8_lossy(wire);
    let start = text.strip_prefix("SIP/2.0 ").unwrap_or(&text);
    start.split(' ').next().unwrap_or_default().to_string()
}

/// The kinds of message the turns of `call` sent, each once, in order.
fn drawn(call: &Session<'_>) -> Vec<String> {
    let mut kinds = Vec::new();
    for kind in wires(call).iter().map(|wire| kind(wire)) {
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

/// `step` stating `stated`, taken by a copy of `call`, whose INVITE was
/// `dialled` bytes.
fn stepped((dialled, mut call): (usize, Session<'static>), step: Step, stated: Stated) -> Play {
    let stated_in =
        |call: &Session<'_>| -> usize { call.texts().iter().map(|(_, text)| text.len()).sum() };
    let before = dialled + stated_in(&call);
    call.forget_steps();
    let run = move || {
        let mut call = call.clone();
        let outcome = call.step_edited(step.clone(), &|raw| stating(raw, &stated));
        assert!(outcome.turn().is_some(), "{step:?} takes a turn: {outcome:?}");
        call
    };
    let ran = run();
    let (taken, drawn) = (before + stated_in(&ran), drawn(&ran));
    Play { drawn, taken, take: Box::new(move || sent(&run())) }
}

/// The call the INVITE `raw` dials under `driver`.
fn dialled(driver: &'static Driver, raw: &[u8]) -> Session<'static> {
    let invite = match CustomParser::new().parse(raw) {
        Ok(SipMessage::Request(invite)) => invite,
        other => panic!("alice's INVITE reads: {other:?}"),
    };
    match driver.dial_invite(&invite) {
        Dialling::Dialled(call) => *call,
        Dialling::Final(ended) => {
            panic!("alice's INVITE dials bob: {:?}", ended.call.cdr_events)
        }
        Dialling::Refused => panic!("alice's INVITE opens a call"),
    }
}

/// `make`'s driver, outliving the calls it dials, and alice's INVITE under it
/// stating `stated`.
fn inviting(make: fn() -> Driver, stated: &Stated) -> (&'static Driver, Vec<u8>) {
    let driver: &'static Driver = Box::leak(Box::new(make()));
    (driver, stating(&driver.invite_text(), stated))
}

/// The message of `flow` stating `stated`.
fn played(flow: &Flow, stated: Stated) -> Play {
    let Some(step) = flow.step.clone() else {
        let (driver, raw) = inviting(flow.driver, &stated);
        let taken = raw.len();
        let left = move || {
            let call = dialled(driver, &raw);
            let bob = call.peer("b-1").and_then(|bob| bob.dialled_by.as_ref());
            bob.expect("the INVITE that dialled bob").image().to_vec()
        };
        return Play { drawn: vec![kind(&left())], taken, take: Box::new(move || left().len()) };
    };
    let (driver, raw) = inviting(flow.driver, &Stated::default());
    let mut call = dialled(driver, &raw);
    (flow.before)(&mut call);
    stepped((raw.len(), call), step, stated)
}

/// The instructions `play` retires.
fn work(play: &Play) -> f64 {
    let least = insn_counter::least_of_three(&play.take);
    least.expect("a user-space instruction counter") as f64
}

/// What is wrong with `play(n)` against `play(2 n)`, each past `play(0)`. What
/// each sends is judged, and that it `draws` those kinds of message, `play(0)`
/// no other: a message refused is not one that was read, laid out and relayed.
fn judged(name: &str, n: usize, draws: &[&str], play: impl Fn(usize) -> Play) -> Option<String> {
    let [none, one, two] = [0, n, 2 * n].map(play);
    let others = none.drawn.iter().any(|kind| !draws.contains(&kind.as_str()));
    if others || one.drawn != draws || two.drawn != draws {
        return Some(format!("{name}: draws {:?}, {:?}, {:?}", none.drawn, one.drawn, two.drawn));
    }
    let [base, few, many] = [&none, &one, &two].map(work);
    let growth = (many - base) / (few - base).max(1.0);
    let own = (none.take)();
    let [half, whole] = [&one, &two].map(|play| ((play.take)(), play.taken));
    let amplified = |(sends, heard): (usize, usize)| sends > own + AMPLIFIED * heard;
    (growth >= GROWTH || amplified(half) || amplified(whole)).then(|| {
        format!("{name}: work ×{growth:.2}, bytes sent for bytes heard {half:?} then {whole:?}")
    })
}

fn assert_none(breaches: &[String]) {
    assert!(breaches.is_empty(), "{} rows past a bound:\n{}", breaches.len(), breaches.join("\n"));
}

/// Every shape in every flow.
#[test]
fn a_message_twice_the_size_costs_no_more_than_in_proportion() {
    let mut breaches = Vec::new();
    for flow in FLOWS {
        for shape in SHAPES {
            let name = format!("{} | {}", flow.name, shape.name);
            let stated = |n| if n == 0 { Stated::default() } else { (shape.stated)(n) };
            breaches.extend(judged(&name, shape.n, flow.draws, |n| played(flow, stated(n))));
        }
    }
    assert_none(&breaches);
}

/// What a call's peers have it hold, `n` times over, and the message it then
/// takes: [`PLAIN`] with what the row changes.
struct Holding {
    name: &'static str,
    n: usize,
    driver: fn() -> Driver,
    invite: fn(usize) -> Stated,
    held: fn(usize, &mut Session<'_>),
    step: fn(usize) -> Step,
    stated: fn(usize) -> Stated,
    /// The kinds of message the step draws, each once, methods and statuses:
    /// none where it asks the decision backend and waits.
    draws: &'static [&'static str],
}

/// A call dialled, bob then answering it.
const PLAIN: Holding = Holding {
    name: "",
    n: SECTIONS,
    driver: Driver::new,
    invite: plain,
    held: |_, _| {},
    step: |_| Step::Answers("b-1", 200),
    stated: plain,
    draws: &["200"],
};

fn plain(_: usize) -> Stated {
    Stated::default()
}

/// `n` forks of bob's INVITE each ring by `step`, whose tag is `fork`.
fn forked(n: usize, call: &mut Session<'_>, step: &Step) {
    for k in 0..n {
        let tag = format!("tag=fork-{k}");
        let edit = |raw: &[u8]| String::from_utf8_lossy(raw).replace("tag=fork", &tag).into_bytes();
        call.step_edited(step.clone(), &edit);
    }
}

/// alice's re-INVITE of `n` sections, bob's answer to it and her ACK.
fn widened(n: usize, call: &mut Session<'_>) {
    bridged(call);
    let wide = described("", &sections(n.max(1), ""));
    for step in [Step::Sends("a", Method::Invite), Step::AnswersSent("b-1", 200)] {
        call.step_edited(step, &|raw| stating(raw, &wide));
    }
    call.run([Step::AliceAcks]);
}

/// `n` shares of the longest line, as text.
fn long(n: usize) -> String {
    "x".repeat(n * LINE / SECTIONS)
}

/// `media` under a session-level direction on a long line: blanks behind the
/// token, which a reader passes over.
fn directed(n: usize, media: &str) -> Stated {
    described(&format!("a=sendrecv{}\r\n", " ".repeat(n * LINE / SECTIONS)), media)
}

/// One section stating its own connection address, on a long line, and the
/// session none.
fn one_long_connection(n: usize) -> Stated {
    let media = format!("m=audio 20000 RTP/AVP 0\r\nc=IN IP4 192.0.2.1 {}\r\n", long(n));
    let sdp = format!("v=0\r\no=x 7 7 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n{media}");
    Stated { lines: String::new(), body: Some(("application/sdp", sdp)) }
}

/// One section whose static format is mapped `n` times.
fn mapped_often(n: usize) -> Stated {
    described("", &sections(1, &"a=rtpmap:0 PCMU/8000\r\n".repeat(8 * n)))
}

/// One section whose static format is mapped once, on a long line.
fn mapped_long(n: usize) -> Stated {
    described("", &sections(1, &format!("a=rtpmap:0 PCMU/8000/{}\r\n", long(n))))
}

/// A long origin line, and `n` short ones behind it.
fn origins(n: usize) -> Stated {
    let more = "o=x 7 7 IN IP4 192.0.2.1\r\n".repeat(8 * n);
    let first = format!("o=x{} 7 7 IN IP4 192.0.2.1\r\n", long(n));
    let sdp =
        format!("v=0\r\n{first}{more}s=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n{}", sections(1, ""));
    Stated { lines: String::new(), body: Some(("application/sdp", sdp)) }
}

/// `n` session attributes over as many sections, bob's early media: he
/// authorizes it (RFC 5009).
fn early_media(n: usize) -> Stated {
    let attributes = listed(n, |k| format!("a=x-attr-{k}:{k}\r\n"));
    let sdp = described(&attributes, &sections(n.max(1), ""));
    Stated { lines: "P-Early-Media: sendrecv\r\n".to_string(), ..sdp }
}

/// The same description under another origin.
fn early_media_restated(n: usize) -> Stated {
    let Stated { lines, body } = early_media(n);
    Stated { lines, body: body.map(|(ctype, sdp)| (ctype, sdp.replace("o=x 7 7", "o=x 8 8"))) }
}

/// alice takes a reliable provisional (RFC 3262 §3).
fn reliable() -> Driver {
    Driver::new().with_caller_lines(&[("Supported", "100rel")])
}

fn promoting() -> Driver {
    masking(RelayFirst18xStrategy::PromotePemTo200)
}

/// Every description in canonical form.
#[derive(Debug)]
struct Canonical;

impl SdpFormPolicy for Canonical {
    fn form(&self, _: &SdpCrossing) -> SdpForm {
        SdpForm::Canonical
    }
}

fn canonical() -> Driver {
    Driver::new().with_config(|config| config.sdp_form = std::sync::Arc::new(Canonical))
}

/// One fork of bob's INVITE rings reliably `n` times over (RFC 3262 §3).
fn rung(n: usize, call: &mut Session<'_>) {
    let held = call.call().provisionals.len();
    for k in 1..=n {
        let rseq = format!("RSeq: {k}\r\n");
        let edit = |raw: &[u8]| {
            let raw = String::from_utf8_lossy(raw).into_owned();
            let numbered = |line: &str| match line.starts_with("RSeq:") {
                true => rseq.clone(),
                false => line.to_string(),
            };
            raw.split_inclusive("\r\n").map(numbered).collect::<String>().into_bytes()
        };
        call.step_edited(Step::AnswersReliably("b-1", 183), &edit);
    }
    assert_eq!(call.call().provisionals.len(), held + n, "each ring held");
}

/// The leg of a call's `k`-th route.
fn route_leg(k: usize) -> &'static str {
    Box::leak(format!("b-{}", k + 1).into_boxed_str())
}

/// `n` routes each refused at once and failed over, the next one ringing.
fn failed_over(n: usize, call: &mut Session<'_>) {
    for k in 0..n {
        let payload = serde_json::json!({
            "destination": {"host": "192.0.2.7", "port": 5071},
            "new_ruri": "sip:bob@192.0.2.7:5071",
            "features": serde_json::to_value(default_platform_features()).expect("features"),
        });
        call.run([
            Step::Answers(route_leg(k), 486),
            Step::FailureAnswers { outcome: "failover", payload },
        ]);
    }
    call.run([Step::Answers(route_leg(n), 180)]);
}

const HOLDINGS: &[Holding] = &[
    Holding {
        name: "routes failed over, then the last one's 2xx",
        n: ROUNDS,
        held: failed_over,
        step: |n| Step::Answers(route_leg(n), 200),
        ..PLAIN
    },
    Holding {
        name: "routes failed over, then a CANCEL",
        n: ROUNDS,
        held: failed_over,
        step: |_| Step::AliceCancels,
        draws: &["CANCEL"],
        ..PLAIN
    },
    Holding {
        name: "forks ringing, then the 2xx",
        n: FORKS,
        held: |n, call| forked(n, call, &Step::ForkAnswers("fork", 180)),
        ..PLAIN
    },
    Holding {
        name: "forks' reliable rings, then the 2xx",
        n: FORKS,
        driver: reliable,
        held: |n, call| {
            forked(n, call, &Step::ForkAnswersReliably("fork", 183));
            assert_eq!(call.call().provisionals.len(), n, "each ring held");
        },
        draws: &["200", "PRACK"],
        ..PLAIN
    },
    Holding {
        name: "one fork's reliable rings, then the 2xx",
        n: ROUNDS,
        driver: reliable,
        held: rung,
        draws: &["200", "PRACK"],
        ..PLAIN
    },
    Holding {
        name: "one fork's reliable rings, then a CANCEL",
        n: ROUNDS,
        driver: reliable,
        held: rung,
        step: |_| Step::AliceCancels,
        draws: &["PRACK", "CANCEL"],
        ..PLAIN
    },
    Holding {
        name: "forks ringing, then bob refuses",
        n: FORKS,
        held: |n, call| forked(n, call, &Step::ForkAnswers("fork", 180)),
        step: |_| Step::Answers("b-1", 603),
        draws: &[],
        ..PLAIN
    },
    Holding {
        name: "forks' 2xx, then a BYE",
        n: FORKS,
        held: |n, call| {
            bridged(call);
            forked(n, call, &Step::ForkAnswers("fork", 200));
        },
        step: |_| Step::Sends("a", Method::Bye),
        draws: &["200", "BYE"],
        ..PLAIN
    },
    Holding {
        name: "a wide session, then one section with the longest direction line",
        held: widened,
        step: |_| Step::Sends("a", Method::Invite),
        stated: |n| directed(n, &sections(1, "")),
        draws: &["INVITE"],
        ..PLAIN
    },
    Holding {
        name: "a wide session, then one section with the longest connection line",
        held: widened,
        step: |_| Step::Sends("a", Method::Invite),
        stated: one_long_connection,
        draws: &["INVITE"],
        ..PLAIN
    },
    Holding {
        name: "a long direction line over many sections, in canonical form",
        driver: canonical,
        held: |_, call| bridged(call),
        step: |_| Step::Sends("a", Method::Invite),
        stated: |n| directed(n, &sections(n.max(1), "")),
        draws: &["INVITE"],
        ..PLAIN
    },
    Holding {
        name: "a format mapped often, answered to an offer mapping it on the longest line",
        driver: fake_prack,
        invite: mapped_often,
        held: |_, call| masked(call),
        step: |_| Step::Sends("b-1", Method::Update),
        stated: mapped_long,
        ..PLAIN
    },
    Holding {
        name: "many origin lines behind the longest, answered out of",
        driver: fake_prack,
        invite: origins,
        held: |_, call| masked(call),
        step: |_| Step::Sends("b-1", Method::Update),
        ..PLAIN
    },
    Holding {
        name: "early media promoted, then the 2xx describing as much",
        driver: promoting,
        held: |n, call| {
            let media = early_media(n);
            call.step_edited(Step::Answers("b-1", 183), &|raw| stating(raw, &media));
            call.try_step(Step::AliceAcks);
        },
        stated: early_media_restated,
        draws: &["ACK"],
        ..PLAIN
    },
];

/// Every holding.
#[test]
fn a_message_to_a_call_holding_twice_as_much_costs_no_more_than_in_proportion() {
    let mut breaches = Vec::new();
    for row in HOLDINGS {
        breaches.extend(judged(row.name, row.n, row.draws, |n| {
            let (driver, raw) = inviting(row.driver, &(row.invite)(n));
            let mut call = dialled(driver, &raw);
            (row.held)(n, &mut call);
            stepped((raw.len(), call), (row.step)(n), (row.stated)(n))
        }));
    }
    assert_none(&breaches);
}
