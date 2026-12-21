//! The family's OWN semantics: which INFO or 469 is an occasion, which
//! `Recv-Info` states its taker's set, and when a party relayed the INFO or
//! the 469 rather than owed it.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, InfoPackageUnlisted};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::Obligation;
use super::*;

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const FAR: &str = "127.0.0.1:5080";

/// The caller's tag and the callee's on every call of these views.
const CALLER: &str = "ct";
const CALLEE: &str = "ce";

/// A view under construction: each message a millisecond after the last.
#[derive(Default)]
struct View {
    msgs: Vec<Msg>,
}

/// A request's addressing: its two ends, its Call-ID, its From and To tags.
struct To<'a> {
    src: &'a str,
    dst: &'a str,
    call: &'a str,
    from_tag: &'a str,
    to_tag: Option<&'a str>,
}

impl View {
    fn push(&mut self, mut msg: Msg) -> usize {
        msg.at_us = self.msgs.last().map_or(1_000, |m| m.at_us + 1_000);
        self.msgs.push(msg);
        self.msgs.len() - 1
    }

    /// A request `method` of CSeq `cseq` with `rows`.
    fn request(&mut self, method: &str, to: &To<'_>, cseq: u32, rows: &str) -> usize {
        let branch = format!("z9hG4bK-{}-{method}-{cseq}-{}", to.call, to.src.replace(':', "-"));
        let to_tag = to.to_tag.map(|t| format!(";tag={t}")).unwrap_or_default();
        let head = format!(
            "{method} sip:x@{dst} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {src};branch={branch}\r\n\
             From: <sip:a@h>;tag={from}\r\n\
             To: <sip:b@h>{to_tag}\r\n\
             Call-ID: {call}\r\n\
             CSeq: {cseq} {method}\r\n\
             {rows}Content-Length: 0\r\n\r\n",
            dst = to.dst,
            src = to.src,
            from = to.from_tag,
            call = to.call,
        );
        self.push(Msg {
            refused: false,
            at_us: 0,
            src: to.src.to_string(),
            dst: to.dst.to_string(),
            hop: 0,
            repeat: false,
            kind: Kind::Request { method: method.to_string() },
            call_id: to.call.to_string(),
            cseq,
            cseq_method: method.to_string(),
            via_branch: Some(branch),
            from_tag: Some(to.from_tag.to_string()),
            to_tag: to.to_tag.map(str::to_string),
            head: Some(head.into_bytes()),
            body: Some(Vec::new()),
        })
    }

    /// The response `status` to the request at `at`, its To tag `to_tag`
    /// where the request carried none, with `rows`.
    fn answer(&mut self, at: usize, status: u16, to_tag: &str, rows: &str) -> usize {
        let request = self.msgs[at].clone();
        let to_tag = request.to_tag.clone().unwrap_or_else(|| to_tag.to_string());
        let head = format!("SIP/2.0 {status} X\r\n{rows}Content-Length: 0\r\n\r\n");
        self.push(Msg {
            src: request.dst.clone(),
            dst: request.src.clone(),
            kind: Kind::Response { status },
            to_tag: Some(to_tag),
            head: Some(head.into_bytes()),
            ..request
        })
    }

    /// A copy of the message at `at`, marked a repeat.
    fn repeat(&mut self, at: usize) -> usize {
        let mut copy = self.msgs[at].clone();
        copy.repeat = true;
        self.push(copy)
    }

    /// The call from `src` into `peer` on `call`, its INVITE stating
    /// `offered` and its 200 `answered`, so its dialog is witnessed.
    fn call(&mut self, (src, peer): (&str, &str), call: &str, offered: &str, answered: &str) {
        let invite = self.request("INVITE", &caller(src, peer, call, None), 1, offered);
        let ok = self.answer(invite, 200, CALLEE, answered);
        self.request("ACK", &caller(src, peer, call, Some(CALLEE)), 1, "");
        let _ = ok;
    }

    fn findings(&self, rule: &dyn Obligation) -> Vec<Finding> {
        let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
        for m in &self.msgs {
            for ep in [&m.src, &m.dst] {
                endpoint_last_us.insert(ep.clone(), m.at_us);
            }
        }
        let last_us = self.msgs.last().map_or(0, |m| m.at_us);
        let obs = Observation { last_us, endpoint_last_us, closed: true, own_socket: None };
        crate::registry::judged_alone(rule, &WireView { msgs: &self.msgs, obs: &obs })
    }

    /// Each finding of `rule` as `(charged, anchor, decision)`.
    fn judged(&self, rule: &dyn Obligation) -> Vec<(String, usize, Decision)> {
        self.findings(rule).into_iter().map(|f| (f.emitter, f.anchor, f.decision)).collect()
    }
}

/// A request from the caller's side of `call`.
fn caller<'a>(src: &'a str, dst: &'a str, call: &'a str, to_tag: Option<&'a str>) -> To<'a> {
    To { src, dst, call, from_tag: CALLER, to_tag }
}

/// A request from the callee's side of `call`.
fn callee<'a>(src: &'a str, dst: &'a str, call: &'a str) -> To<'a> {
    To { src, dst, call, from_tag: CALLEE, to_tag: Some(CALLER) }
}

fn compliant(d: &Decision) -> bool {
    matches!(d, Decision::Compliant)
}

fn undecidable(d: &Decision) -> bool {
    matches!(d, Decision::Undecidable(_))
}

fn absent(d: &Decision, want: &str) -> bool {
    matches!(d, Decision::Violated(Evidence::RequiredHeaderAbsent { header, .. }) if header == want)
}

// ── info-inside-dialog ──────────────────────────────────────────────────

#[test]
fn an_info_with_a_to_tag_is_compliant_and_one_without_is_charged_to_its_sender() {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "", "");
    let tagged = v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let tagless = v.request("INFO", &caller(ALICE, BOB, "c1", None), 3, "");
    v.repeat(tagless);
    let judged = v.judged(&InfoInsideDialog);
    assert!(
        matches!(&judged[..], [(_, a, d), (who, b, e)]
            if *a == tagged && compliant(d) && who == ALICE && *b == tagless
                && absent(e, "To;tag")),
        "RFC 6086 §4.2.1, a repeat opens nothing: {judged:?}"
    );
}

// ── bad-info-package-recv-info ──────────────────────────────────────────

/// Alice's packaged INFO to Bob on `c1`, refused 469 with `rows`.
fn refused_469(rows: &str) -> (View, usize) {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "", "");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "Info-Package: foo\r\n");
    let refusal = v.answer(info, 469, CALLEE, rows);
    (v, refusal)
}

#[test]
fn a_469_stating_a_recv_info_even_empty_is_compliant() {
    for rows in ["Recv-Info: bar\r\n", "Recv-Info:\r\n"] {
        let (v, refusal) = refused_469(rows);
        let judged = v.judged(&BadInfoPackageRecvInfo);
        assert!(
            matches!(&judged[..], [(who, a, d)] if who == BOB && *a == refusal && compliant(d)),
            "{rows:?}: {judged:?}"
        );
    }
}

#[test]
fn a_469_with_no_recv_info_is_charged_to_its_sender() {
    let (v, refusal) = refused_469("");
    let judged = v.judged(&BadInfoPackageRecvInfo);
    assert!(
        matches!(&judged[..], [(who, a, d)] if who == BOB && *a == refusal && absent(d, "Recv-Info")),
        "RFC 6086 §4.2.2: {judged:?}"
    );
}

#[test]
fn a_469_to_another_method_is_no_occasion() {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "", "");
    let update = v.request("UPDATE", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    v.answer(update, 469, CALLEE, "");
    assert!(v.judged(&BadInfoPackageRecvInfo).is_empty());
}

/// Alice INFOs Bob, Bob relays it to Far on `c2`, and Far's 469 stating
/// `far_rows` comes back as Bob's 469 stating `bob_rows`.
fn relayed_469(far_rows: &str, bob_rows: &str) -> Vec<Finding> {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "", "");
    v.call((BOB, FAR), "c2", "", "");
    let rows = "Info-Package: foo\r\n";
    let info = v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, rows);
    let onward = v.request("INFO", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, rows);
    v.answer(onward, 469, CALLEE, far_rows);
    v.answer(info, 469, CALLEE, bob_rows);
    v.findings(&BadInfoPackageRecvInfo)
}

#[test]
fn a_469_carrying_onward_the_one_its_emitter_took_is_marked_relayed() {
    let findings = relayed_469("", "");
    let bob = findings.iter().find(|f| f.emitter == BOB && f.taker == ALICE).unwrap();
    assert!(bob.violated() && bob.relayed, "the relay carries Far's offence: {findings:?}");
    let far = findings.iter().find(|f| f.emitter == FAR).unwrap();
    assert!(far.violated() && !far.relayed, "Far is charged on its own hop: {findings:?}");

    let own = relayed_469("Recv-Info: bar\r\n", "");
    let bob = own.iter().find(|f| f.emitter == BOB && f.taker == ALICE).unwrap();
    assert!(bob.violated() && !bob.relayed, "Bob dropped the set Far stated: {own:?}");
}

// ── undeclared-info-package-469 ─────────────────────────────────────────

/// Alice calls Bob, who states `bob_rows` in his 200; then Alice INFOs Bob
/// with `info_rows` and Bob answers `status`.
fn info_answered(bob_rows: &str, info_rows: &str, status: u16) -> (View, usize, usize) {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "Recv-Info: foo\r\n", bob_rows);
    let info = v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, info_rows);
    let answer = v.answer(info, status, CALLEE, "Recv-Info: foo\r\n");
    (v, info, answer)
}

#[test]
fn an_unlisted_package_refused_469_is_compliant_and_accepted_2xx_is_charged_to_its_taker() {
    let (v, info, _) = info_answered("Recv-Info: foo\r\n", "Info-Package: bar\r\n", 469);
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(
        matches!(&judged[..], [(who, a, d)] if who == BOB && *a == info && compliant(d)),
        "{judged:?}"
    );

    let (v, info, _) = info_answered("Recv-Info: foo\r\n", "Info-Package: bar\r\n", 200);
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(
        matches!(&judged[..], [(who, a, Decision::Violated(Evidence::InfoPackageUnlisted(
            InfoPackageUnlisted { package, stated_msg: 1, answered_status: 200, .. })))]
            if who == BOB && *a == info && package == "bar"),
        "RFC 6086 §4.2.2: {judged:?}"
    );
}

#[test]
fn a_listed_package_or_a_legacy_info_is_no_occasion() {
    let (v, ..) = info_answered("Recv-Info: Foo\r\n", "Info-Package: foo\r\n", 200);
    assert!(v.judged(&UndeclaredInfoPackage469).is_empty(), "names compare as tokens");
    let (v, ..) = info_answered("Recv-Info:\r\n", "", 200);
    assert!(v.judged(&UndeclaredInfoPackage469).is_empty(), "a legacy INFO names none");
}

#[test]
fn a_taker_that_stated_no_recv_info_or_refused_otherwise_is_undecided() {
    let (v, ..) = info_answered("", "Info-Package: bar\r\n", 200);
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "§5.2.2: {judged:?}");

    let (v, ..) = info_answered("Recv-Info: foo\r\n", "Info-Package: bar\r\n", 415);
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "no other code: {judged:?}");
}

#[test]
fn a_set_stated_in_a_rejected_exchange_rolls_back_and_one_unsettled_is_undecided() {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "Recv-Info: foo\r\n", "Recv-Info: foo\r\n");
    let reinvite = v.request("INVITE", &callee(BOB, ALICE, "c1"), 1, "Recv-Info: bar\r\n");
    v.answer(reinvite, 488, CALLER, "");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLEE, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(
        matches!(
            &judged[..],
            [(
                _,
                _,
                Decision::Violated(Evidence::InfoPackageUnlisted(InfoPackageUnlisted {
                    stated_msg: 1,
                    ..
                }))
            )]
        ),
        "RFC 6086 §5.2.4: Bob's set is foo again: {judged:?}"
    );

    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "Recv-Info: foo\r\n", "Recv-Info: foo\r\n");
    v.request("UPDATE", &callee(BOB, ALICE, "c1"), 1, "Recv-Info: baz\r\n");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLEE, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "may roll back: {judged:?}");
}

/// Alice calls Bob, who rings with a 183 stating `Recv-Info: foo` and
/// carrying `rseq`, then answers with a 200 stating none; then Alice INFOs
/// Bob for `bar` and Bob answers 200.
fn rung_then_info(rseq: &str) -> Vec<(String, usize, Decision)> {
    let mut v = View::default();
    let invite = v.request("INVITE", &caller(ALICE, BOB, "c1", None), 1, "");
    v.answer(invite, 183, CALLEE, &format!("Recv-Info: foo\r\n{rseq}"));
    v.answer(invite, 200, CALLEE, "");
    v.request("ACK", &caller(ALICE, BOB, "c1", Some(CALLEE)), 1, "");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLEE, "");
    v.judged(&UndeclaredInfoPackage469)
}

#[test]
fn a_set_stated_toward_another_fork_is_not_the_infos_dialogs() {
    let mut v = View::default();
    let invite = v.request("INVITE", &caller(ALICE, BOB, "c1", None), 1, "Recv-Info: foo\r\n");
    for fork in ["f1", "f2"] {
        v.answer(invite, 200, fork, "");
        v.request("ACK", &caller(ALICE, BOB, "c1", Some(fork)), 1, "");
    }
    let update =
        v.request("UPDATE", &caller(ALICE, BOB, "c1", Some("f2")), 2, "Recv-Info: bar\r\n");
    v.answer(update, 200, "f2", "");
    let from_f1 = To { src: BOB, dst: ALICE, call: "c1", from_tag: "f1", to_tag: Some(CALLER) };
    let info = v.request("INFO", &from_f1, 1, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLER, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(
        matches!(&judged[..], [(who, _, Decision::Violated(Evidence::InfoPackageUnlisted(_)))]
            if who == ALICE),
        "Alice's set toward f1 is the INVITE's: {judged:?}"
    );
}

#[test]
fn a_crossing_request_of_the_same_cseq_settles_no_set() {
    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "Recv-Info: foo\r\n", "Recv-Info: foo\r\n");
    v.request("INVITE", &callee(BOB, ALICE, "c1"), 5, "Recv-Info: bar\r\n");
    let alices = v.request("INVITE", &caller(ALICE, BOB, "c1", Some(CALLEE)), 5, "");
    v.answer(alices, 491, CALLEE, "");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 6, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLEE, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(
        matches!(&judged[..], [(_, _, d)] if undecidable(d)),
        "Bob's re-INVITE is still open: {judged:?}"
    );
}

#[test]
fn a_reliable_provisional_states_a_set_and_an_unreliable_one_does_not() {
    let judged = rung_then_info("RSeq: 1\r\n");
    assert!(
        matches!(&judged[..], [(_, _, Decision::Violated(Evidence::InfoPackageUnlisted(_)))]),
        "RFC 6086 §5.2.3: {judged:?}"
    );
    let judged = rung_then_info("");
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "no set stated: {judged:?}");
}

#[test]
fn an_unwitnessed_dialog_or_a_relayed_info_is_undecided() {
    let mut v = View::default();
    let ok = v.request("UPDATE", &callee(BOB, ALICE, "c1"), 1, "Recv-Info: foo\r\n");
    v.answer(ok, 200, CALLER, "");
    let info =
        v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "Info-Package: bar\r\n");
    v.answer(info, 200, CALLEE, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "unwitnessed: {judged:?}");

    let mut v = View::default();
    v.call((ALICE, BOB), "c1", "Recv-Info: foo\r\n", "Recv-Info: foo\r\n");
    v.call((BOB, FAR), "c2", "Recv-Info: foo\r\n", "Recv-Info: foo\r\n");
    let rows = "Info-Package: bar\r\n";
    let info = v.request("INFO", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, rows);
    let onward = v.request("INFO", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, rows);
    v.answer(onward, 200, CALLEE, "");
    v.answer(info, 200, CALLEE, "");
    let judged = v.judged(&UndeclaredInfoPackage469);
    let bob = judged.iter().find(|(who, ..)| who == BOB).unwrap();
    assert!(undecidable(&bob.2), "Bob passed Far's answer back: {judged:?}");
    let far = judged.iter().find(|(who, ..)| who == FAR).unwrap();
    assert!(matches!(far.2, Decision::Violated(_)), "Far is charged on its hop: {judged:?}");
}
