//! Which subscriptions a dialog carries, as the three rules read them: when a
//! REFER opens one, which NOTIFY names it, when it ends, and when a party
//! relayed the request rather than owed its answer.

use std::collections::BTreeMap;

use crate::verdict::{
    Decision, Evidence, Finding, NotifyAfterEnd, NotifyUnsubscribed, UnnotifiedSubscription,
};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::super::{Obligation, T1_64_US};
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
        let mut head = format!(
            "{method} sip:x@{dst} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {src};branch={branch}\r\n\
             From: <sip:a@h>;tag={from}\r\n\
             To: <sip:b@h>{to_tag}\r\n\
             Call-ID: {call}\r\n\
             CSeq: {cseq} {method}\r\n",
            dst = to.dst,
            src = to.src,
            from = to.from_tag,
            call = to.call,
        );
        head.push_str(rows);
        head.push_str("Content-Length: 0\r\n\r\n");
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

    /// The final `status` to the request at `at`, its To tag `to_tag` where
    /// the request carried none, with `rows`.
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

    /// The request at `at` as the proxy it reached forwards it to `dst`
    /// (RFC 3261 §16.6): its own Via on top, the rest unchanged.
    fn forward(&mut self, at: usize, dst: &str) -> usize {
        let request = self.msgs[at].clone();
        let branch = format!("z9hG4bK-fwd-{at}");
        let head = String::from_utf8(request.head.clone().unwrap_or_default()).unwrap();
        let (start, rest) = head.split_once("\r\n").unwrap_or((&head, ""));
        let head = format!("{start}\r\nVia: SIP/2.0/UDP {};branch={branch}\r\n{rest}", request.dst);
        self.push(Msg {
            src: request.dst.clone(),
            dst: dst.to_string(),
            via_branch: Some(branch),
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

    /// The call into `peer` on `call`, answered, so its dialog is witnessed
    /// and shown: Alice calls Bob, and Bob, the relay, calls Far.
    fn call(&mut self, peer: &str, call: &str) {
        let src = if peer == FAR { BOB } else { ALICE };
        let invite = self.request("INVITE", &caller(src, peer, call, None), 1, "");
        self.answer(invite, 200, CALLEE, "");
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
        rule.eval(&WireView { msgs: &self.msgs, obs: &obs })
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

/// The rows of a refer NOTIFY stating `state`, `id` where `Some`.
fn refer_rows(state: &str, id: Option<u32>) -> String {
    let event = id.map_or("refer".to_string(), |id| format!("refer;id={id}"));
    format!("Event: {event}\r\nSubscription-State: {state}\r\n")
}

const PENDING: &str = "pending;expires=60";
const TERMINATED: &str = "terminated;reason=noresource";

fn compliant(d: &Decision) -> bool {
    matches!(d, Decision::Compliant)
}

fn undecidable(d: &Decision) -> bool {
    matches!(d, Decision::Undecidable(_))
}

// ── refer-immediate-notify ──────────────────────────────────────────────

/// Alice REFERs Bob in her call to him, and Bob accepts with a 202.
fn referred() -> (View, usize, usize) {
    let mut v = View::default();
    v.call(BOB, "c1");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let ok = v.answer(refer, 202, CALLEE, "");
    (v, refer, ok)
}

#[test]
fn an_accepted_refer_notified_before_or_after_its_2xx_is_compliant() {
    let (mut after, _, ok) = referred();
    after.request("NOTIFY", &callee(BOB, ALICE, "c1"), 1, &refer_rows(PENDING, None));
    assert!(
        matches!(&after.judged(&ReferImmediateNotify)[..], [(_, a, d)] if *a == ok && compliant(d))
    );

    let mut before = View::default();
    before.call(BOB, "c1");
    let refer = before.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    before.request("NOTIFY", &callee(BOB, ALICE, "c1"), 1, &refer_rows(PENDING, Some(2)));
    before.answer(refer, 202, CALLEE, "");
    let judged = before.judged(&ReferImmediateNotify);
    assert!(matches!(&judged[..], [(_, _, d)] if compliant(d)), "RFC 3515 §2.4.4: {judged:?}");
}

#[test]
fn an_accepted_refer_never_notified_is_charged_to_its_uas() {
    let (v, refer, ok) = referred();
    let findings = v.findings(&ReferImmediateNotify);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!((f.emitter.as_str(), f.taker.as_str()), (BOB, ALICE));
    assert!(
        matches!(&f.decision, Decision::Violated(Evidence::UnnotifiedSubscription(UnnotifiedSubscription { unnotified_msg, refer_msg, status: 202, .. })) if *unnotified_msg == ok && *refer_msg == refer),
        "{f:?}"
    );

    let open = Observation { last_us: v.msgs[ok].at_us + 1_000_000, ..Observation::default() };
    let early = ReferImmediateNotify.eval(&WireView { msgs: &v.msgs, obs: &open });
    assert!(undecidable(&early[0].decision), "an open observation inside 64·T1: {early:?}");
}

/// The proxy every request of [`proxied`] crosses.
const PROXY: &str = "127.0.0.1:5090";

/// `method` of CSeq `cseq` with `rows`, sent by `src` on `to`'s dialog
/// through the proxy to `dst`, answered `status` by `dst` and passed back.
fn proxied(v: &mut View, method: &str, to: &To<'_>, dst: &str, cseq: u32, rows: &str, status: u16) {
    let first = v.request(method, &To { dst: PROXY, ..*to }, cseq, rows);
    let copy = v.forward(first, dst);
    v.answer(copy, status, CALLEE, "");
    v.answer(first, status, CALLEE, "");
}

/// Alice calls Bob through a proxy that record-routes, and Bob REFERs her.
fn proxied_refer() -> View {
    let mut v = View::default();
    v.call(PROXY, "c1");
    proxied(&mut v, "REFER", &callee(BOB, PROXY, "c1"), ALICE, 1, "", 202);
    v
}

/// A proxy's copies of a REFER, its NOTIFYs and their finals are one
/// request each: the party that accepted is the one judged, once, and the
/// forwarded copy of a NOTIFY is no second NOTIFY.
#[test]
fn a_proxys_copies_are_judged_once_on_the_party_that_answered() {
    let mut v = proxied_refer();
    let alice = caller(ALICE, PROXY, "c1", Some(CALLEE));
    proxied(&mut v, "NOTIFY", &alice, BOB, 2, &refer_rows(PENDING, None), 200);
    proxied(&mut v, "NOTIFY", &alice, BOB, 3, &refer_rows(TERMINATED, None), 200);
    let judged = v.judged(&ReferImmediateNotify);
    assert!(matches!(&judged[..], [(who, _, d)] if who == ALICE && compliant(d)), "{judged:?}");
    let judged = v.judged(&NoNotifyAfterTerminated);
    assert_eq!(judged.len(), 2, "one per NOTIFY, not per copy: {judged:?}");
    assert!(judged.iter().all(|(who, _, d)| who == ALICE && compliant(d)), "{judged:?}");
    assert!(v.judged(&NotifyWithoutSubscription481).is_empty());
}

/// A NOTIFY after the subscription ended, forwarded by the proxy and
/// accepted by its subscriber, charges the subscriber, not the proxy that
/// passed the 200 back; the late NOTIFY charges its notifier once.
#[test]
fn a_late_notify_through_a_proxy_charges_the_subscriber_that_accepted_it() {
    let mut v = proxied_refer();
    let alice = caller(ALICE, PROXY, "c1", Some(CALLEE));
    proxied(&mut v, "NOTIFY", &alice, BOB, 2, &refer_rows(TERMINATED, None), 200);
    proxied(&mut v, "NOTIFY", &alice, BOB, 3, &refer_rows("active;expires=60", None), 200);
    let judged = v.judged(&NotifyWithoutSubscription481);
    assert!(
        matches!(&judged[..], [(who, _, Decision::Violated(_))] if who == BOB),
        "the subscriber that answered 200: {judged:?}"
    );
    let violated: Vec<_> = v
        .judged(&NoNotifyAfterTerminated)
        .into_iter()
        .filter(|(_, _, d)| matches!(d, Decision::Violated(_)))
        .collect();
    assert!(matches!(&violated[..], [(who, _, _)] if who == ALICE), "{violated:?}");
}

/// A REFER that forms no subscription is no occasion: refused, declined by
/// `Refer-Sub: false` (RFC 4488 §4), or requiring `nosub` (RFC 7614 §5.3).
#[test]
fn a_refer_forming_no_subscription_owes_no_notify() {
    let mut v = View::default();
    v.call(BOB, "c1");
    let to = caller(ALICE, BOB, "c1", Some(CALLEE));
    let refused = v.request("REFER", &to, 2, "");
    v.answer(refused, 403, CALLEE, "");
    let declined = v.request("REFER", &to, 3, "Refer-Sub: false\r\n");
    v.answer(declined, 202, CALLEE, "Refer-Sub: false\r\n");
    let nosub = v.request("REFER", &to, 4, "Require: nosub\r\n");
    v.answer(nosub, 202, CALLEE, "");
    assert!(v.judged(&ReferImmediateNotify).is_empty());
}

/// A NOTIFY names a later REFER by its CSeq: the first REFER's NOTIFY does not
/// meet the second's obligation (RFC 3515 §2.4.6). An id-less one, which a
/// notifier breaking §2.4.6 may have meant for it, leaves it undecided.
#[test]
fn a_second_refer_is_met_only_by_a_notify_naming_its_cseq() {
    let (mut v, _, _) = referred();
    let second = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 3, "");
    let ok = v.answer(second, 202, CALLEE, "");
    v.request("NOTIFY", &callee(BOB, ALICE, "c1"), 1, &refer_rows(PENDING, Some(2)));
    let second_judged = |v: &View| {
        v.judged(&ReferImmediateNotify).into_iter().filter(|(_, a, _)| *a == ok).collect::<Vec<_>>()
    };
    assert!(matches!(&second_judged(&v)[..], [(_, _, Decision::Violated(_))]));

    v.request("NOTIFY", &callee(BOB, ALICE, "c1"), 2, &refer_rows(PENDING, None));
    assert!(matches!(&second_judged(&v)[..], [(_, _, d)] if undecidable(d)));

    v.request("NOTIFY", &callee(BOB, ALICE, "c1"), 3, &refer_rows(PENDING, Some(3)));
    assert!(v.judged(&ReferImmediateNotify).iter().all(|(_, _, d)| compliant(d)));
}

/// Bob took Alice's REFER on one call, passed it to Far on another and Far's
/// 202 back: while Far sends no NOTIFY, Bob's own occasion is undecided and
/// Far is charged; once Far notified, Bob owes the relay of it.
#[test]
fn a_refer_relayed_onward_charges_the_far_party_that_never_notified() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let onward = v.request("REFER", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, "");
    let far_ok = v.answer(onward, 202, CALLEE, "");
    let ok = v.answer(refer, 202, CALLEE, "");
    let judged = v.judged(&ReferImmediateNotify);
    assert!(
        matches!(&judged[..], [(far, a, Decision::Violated(_)), (bob, b, Decision::Undecidable(_))]
            if far == FAR && *a == far_ok && bob == BOB && *b == ok),
        "{judged:?}"
    );

    v.request("NOTIFY", &callee(FAR, BOB, "c2"), 1, &refer_rows(PENDING, None));
    let judged = v.judged(&ReferImmediateNotify);
    assert!(
        matches!(&judged[..], [(_, _, Decision::Compliant), (bob, _, Decision::Violated(_))] if bob == BOB),
        "the far NOTIFY was Bob's to pass on: {judged:?}"
    );
}

/// Bob passed Alice's REFER on to Far, and Far's first NOTIFY reached him only
/// after Bob's own 64·T1 had run out: Far is charged, and Bob, relaying it as
/// it arrived, is undecided; Bob not relaying it is charged.
#[test]
fn a_late_far_notify_relayed_on_arrival_leaves_the_relay_undecided() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let onward = v.request("REFER", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, "");
    let far_ok = v.answer(onward, 202, CALLEE, "");
    let ok = v.answer(refer, 202, CALLEE, "");
    let far = v.request("NOTIFY", &callee(FAR, BOB, "c2"), 1, &refer_rows(PENDING, None));
    v.msgs[far].at_us = v.msgs[ok].at_us + T1_64_US + 1_000_000;
    let unrelayed = v.judged(&ReferImmediateNotify);
    v.request("NOTIFY", &callee(BOB, ALICE, "c1"), 1, &refer_rows(PENDING, None));
    let judged = v.judged(&ReferImmediateNotify);
    assert!(
        matches!(&judged[..], [(far, a, Decision::Violated(_)), (bob, b, Decision::Undecidable(_))]
            if far == FAR && *a == far_ok && bob == BOB && *b == ok),
        "{judged:?}"
    );
    assert!(
        matches!(&unrelayed[..], [_, (bob, _, Decision::Violated(_))] if bob == BOB),
        "the late far NOTIFY was Bob's to pass on: {unrelayed:?}"
    );
}

// ── no-notify-after-terminated ──────────────────────────────────────────

#[test]
fn a_notify_after_a_terminated_one_is_charged_to_its_sender() {
    let (mut v, _, _) = referred();
    let to = callee(BOB, ALICE, "c1");
    v.request("NOTIFY", &to, 1, &refer_rows(PENDING, None));
    let ended = v.request("NOTIFY", &to, 2, &refer_rows(TERMINATED, None));
    v.repeat(ended);
    let late = v.request("NOTIFY", &to, 3, &refer_rows(TERMINATED, None));
    let judged = v.judged(&NoNotifyAfterTerminated);
    assert_eq!(judged.len(), 3, "a repeat opens nothing: {judged:?}");
    assert!(judged[..2].iter().all(|(_, _, d)| compliant(d)), "{judged:?}");
    assert!(
        matches!(&judged[2], (bob, a, Decision::Violated(Evidence::NotifyAfterEnd(NotifyAfterEnd { ended_msg, ended_status: 0, .. })))
            if bob == BOB && *a == late && *ended_msg == ended),
        "{judged:?}"
    );
}

/// A terminated NOTIFY refused 500 (taken behind a later CSeq) did not end
/// the subscription: its report sent again is no late NOTIFY, and its
/// subscriber still holds the subscription it names.
#[test]
fn a_terminated_notify_refused_with_another_error_ends_nothing() {
    let (mut v, _, _) = referred();
    let to = callee(BOB, ALICE, "c1");
    let refused = v.request("NOTIFY", &to, 1, &refer_rows(TERMINATED, None));
    v.answer(refused, 500, CALLER, "");
    let again = v.request("NOTIFY", &to, 2, &refer_rows(TERMINATED, None));
    v.answer(again, 200, CALLER, "");
    assert!(v.judged(&NoNotifyAfterTerminated).iter().all(|(_, _, d)| compliant(d)));
    assert!(v.judged(&NotifyWithoutSubscription481).is_empty());
}

/// A 481 to a NOTIFY removes the subscription (RFC 6665 §4.2.2): a NOTIFY
/// sent a T1 after it is late; one sent inside T1 may have crossed it.
#[test]
fn a_notify_after_an_ending_final_is_late_once_t1_passed() {
    let (mut v, _, _) = referred();
    let to = callee(BOB, ALICE, "c1");
    let first = v.request("NOTIFY", &to, 1, &refer_rows(PENDING, None));
    v.answer(first, 481, CALLER, "");
    v.request("NOTIFY", &to, 2, &refer_rows(PENDING, None));
    assert!(undecidable(&v.judged(&NoNotifyAfterTerminated)[1].2));

    let mut late = v.msgs.pop().unwrap();
    late.at_us = v.msgs.last().unwrap().at_us + T1_US;
    v.msgs.push(late);
    let judged = v.judged(&NoNotifyAfterTerminated);
    assert!(
        matches!(
            &judged[1].2,
            Decision::Violated(Evidence::NotifyAfterEnd(NotifyAfterEnd { ended_status: 481, .. }))
        ),
        "{judged:?}"
    );
}

/// A view that witnessed no REFER keys the subscription by dialog, package and
/// `id` alone.
#[test]
fn a_notify_after_a_terminated_one_is_late_without_its_refer() {
    let mut v = View::default();
    v.call(BOB, "c1");
    let to = callee(BOB, ALICE, "c1");
    v.request("NOTIFY", &to, 1, &refer_rows(TERMINATED, Some(7)));
    v.request("NOTIFY", &to, 2, &refer_rows(PENDING, Some(8)));
    v.request("NOTIFY", &to, 3, &refer_rows(PENDING, Some(7)));
    let judged = v.judged(&NoNotifyAfterTerminated);
    assert!(compliant(&judged[1].2), "another id: {judged:?}");
    assert!(matches!(judged[2].2, Decision::Violated(_)), "{judged:?}");
}

/// An id-less NOTIFY after the first REFER's subscription ended, while a
/// second REFER's stands, may be the second's (Opus M5).
#[test]
fn an_id_less_notify_under_a_later_refer_is_undecided() {
    let (mut v, _, _) = referred();
    let to = callee(BOB, ALICE, "c1");
    v.request("NOTIFY", &to, 1, &refer_rows(TERMINATED, None));
    let second = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 3, "");
    v.answer(second, 202, CALLEE, "");
    v.request("NOTIFY", &to, 2, &refer_rows(PENDING, None));
    let judged = v.judged(&NoNotifyAfterTerminated);
    assert!(undecidable(&judged[1].2), "{judged:?}");
}

/// A B2BUA passing on the late NOTIFY its peer wrote relays the offence.
#[test]
fn a_late_notify_relayed_onward_is_marked_relayed() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let onward = v.request("REFER", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, "");
    v.answer(onward, 202, CALLEE, "");
    v.answer(refer, 202, CALLEE, "");
    for (cseq, state) in [(1, TERMINATED), (2, PENDING)] {
        v.request("NOTIFY", &callee(FAR, BOB, "c2"), cseq, &refer_rows(state, None));
        v.request("NOTIFY", &callee(BOB, ALICE, "c1"), cseq, &refer_rows(state, None));
    }
    let violated: Vec<(String, bool)> = v
        .findings(&NoNotifyAfterTerminated)
        .into_iter()
        .filter(Finding::violated)
        .map(|f| (f.emitter, f.relayed))
        .collect();
    assert_eq!(violated, vec![(FAR.to_string(), false), (BOB.to_string(), true)]);
}

// ── notify-without-subscription-481 ─────────────────────────────────────

/// Bob sends Alice a NOTIFY she holds no subscription for, and she answers it
/// `status`.
fn stray(status: u16) -> (View, usize) {
    let mut v = View::default();
    v.call(BOB, "c1");
    let notify = v.request(
        "NOTIFY",
        &callee(BOB, ALICE, "c1"),
        1,
        "Event: dialog\r\nSubscription-State: active;expires=60\r\n",
    );
    v.answer(notify, status, CALLER, "");
    (v, notify)
}

#[test]
fn a_notify_naming_no_subscription_owes_a_4xx_or_5xx() {
    for status in [481, 489, 405, 500] {
        let (v, _) = stray(status);
        assert!(
            matches!(&v.judged(&NotifyWithoutSubscription481)[..], [(_, _, d)] if compliant(d))
        );
    }
    for status in [200, 302, 603] {
        let (v, notify) = stray(status);
        let findings = v.findings(&NotifyWithoutSubscription481);
        let f = &findings[0];
        assert_eq!((f.emitter.as_str(), f.taker.as_str(), f.anchor), (ALICE, BOB, notify));
        assert!(
            matches!(&f.decision, Decision::Violated(Evidence::NotifyUnsubscribed(NotifyUnsubscribed { answered_status, ended_msg: None, .. })) if *answered_status == status),
            "{f:?}"
        );
    }
}

/// A NOTIFY on a standing subscription is no occasion; one after its
/// subscription ended, or on a REFER that was refused, is.
#[test]
fn a_notify_on_an_ended_or_refused_subscription_owes_a_refusal() {
    let (mut v, _, _) = referred();
    let to = callee(BOB, ALICE, "c1");
    let first = v.request("NOTIFY", &to, 1, &refer_rows(PENDING, None));
    v.answer(first, 200, CALLER, "");
    let ended = v.request("NOTIFY", &to, 2, &refer_rows(TERMINATED, None));
    v.answer(ended, 200, CALLER, "");
    let late = v.request("NOTIFY", &to, 3, &refer_rows(PENDING, None));
    v.answer(late, 200, CALLER, "");
    let judged = v.judged(&NotifyWithoutSubscription481);
    assert!(
        matches!(&judged[..], [(alice, a, Decision::Violated(Evidence::NotifyUnsubscribed(NotifyUnsubscribed { ended_msg: Some(e), .. })))]
            if alice == ALICE && *a == late && *e == ended),
        "{judged:?}"
    );

    let mut refused = View::default();
    refused.call(BOB, "c1");
    let refer = refused.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    refused.answer(refer, 403, CALLEE, "");
    let notify = refused.request("NOTIFY", &to, 1, &refer_rows(TERMINATED, None));
    refused.answer(notify, 481, CALLER, "");
    assert!(
        matches!(&refused.judged(&NotifyWithoutSubscription481)[..], [(_, _, d)] if compliant(d))
    );
}

/// A dialog whose creation the view never saw may hold a subscription it
/// cannot know; a dialog no answer showed is the unknown-dialog rule's; a
/// NOTIFY its taker never answered settles nothing.
#[test]
fn an_unwitnessed_unshown_or_unanswered_notify_is_not_decided() {
    let (mut unwitnessed, _) = stray(200);
    unwitnessed.msgs.remove(0);
    let judged = unwitnessed.judged(&NotifyWithoutSubscription481);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "{judged:?}");

    let (mut unshown, _) = stray(200);
    unshown.msgs.remove(1);
    assert!(unshown.judged(&NotifyWithoutSubscription481).is_empty());

    let (mut unanswered, _) = stray(200);
    unanswered.msgs.pop();
    assert!(undecidable(&unanswered.judged(&NotifyWithoutSubscription481)[0].2));
}

/// The view missed Alice's REFER and holds only its retransmission, after
/// Bob's 202 and NOTIFY: the subscription the NOTIFY names may stand, so its
/// 200 is not decided.
#[test]
fn a_notify_ahead_of_the_only_copy_of_its_refer_is_not_decided() {
    let mut v = View::default();
    v.call(BOB, "c1");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    v.answer(refer, 202, CALLEE, "");
    let notify = v.request("NOTIFY", &callee(BOB, ALICE, "c1"), 1, &refer_rows(PENDING, None));
    v.answer(notify, 200, CALLER, "");
    let missed = v.msgs.remove(refer);
    v.push(missed);
    let judged = v.judged(&NotifyWithoutSubscription481);
    assert!(matches!(&judged[..], [(_, _, d)] if undecidable(d)), "{judged:?}");
}

/// Bob relays Alice's REFER to Far: on that hop Bob holds the subscription,
/// so Far's NOTIFY to Bob is no occasion.
#[test]
fn the_relay_holds_the_subscription_of_the_hop_it_sent_the_refer_on() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let refer = v.request("REFER", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, "");
    let onward = v.request("REFER", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, "");
    v.answer(onward, 202, CALLEE, "");
    v.answer(refer, 202, CALLEE, "");
    let far = v.request("NOTIFY", &callee(FAR, BOB, "c2"), 1, &refer_rows(PENDING, None));
    v.answer(far, 200, CALLER, "");
    assert!(v.judged(&NotifyWithoutSubscription481).is_empty());
}

/// Bob took a stray NOTIFY from Alice, passed it to Far, and passed Far's 200
/// back: Far's 200 is judged, Bob's occasion is undecided.
#[test]
fn a_stray_notify_relayed_onward_charges_the_far_answer() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let rows = "Event: dialog\r\nSubscription-State: active;expires=60\r\n";
    let taken = v.request("NOTIFY", &caller(ALICE, BOB, "c1", Some(CALLEE)), 2, rows);
    let onward = v.request("NOTIFY", &caller(BOB, FAR, "c2", Some(CALLEE)), 2, rows);
    v.answer(onward, 200, CALLEE, "");
    v.answer(taken, 200, CALLEE, "");
    let judged = v.judged(&NotifyWithoutSubscription481);
    assert!(
        matches!(&judged[..], [(bob, _, Decision::Undecidable(_)), (far, _, Decision::Violated(_))]
            if bob == BOB && far == FAR),
        "{judged:?}"
    );
}

/// The same relay of a stray `refer` NOTIFY, whose `id` Bob restates as the
/// CSeq of a REFER on his own dialog with Far (RFC 3515 §2.4.6): it is still
/// the NOTIFY he took, so Bob's occasion is undecided and Far's 200 is judged.
#[test]
fn a_stray_notify_relayed_under_another_id_charges_the_far_answer() {
    let mut v = View::default();
    v.call(BOB, "c1");
    v.call(FAR, "c2");
    let taken = v.request(
        "NOTIFY",
        &caller(ALICE, BOB, "c1", Some(CALLEE)),
        2,
        &refer_rows(TERMINATED, Some(2)),
    );
    let onward = v.request(
        "NOTIFY",
        &caller(BOB, FAR, "c2", Some(CALLEE)),
        2,
        &refer_rows(TERMINATED, Some(7)),
    );
    v.answer(onward, 200, CALLEE, "");
    v.answer(taken, 200, CALLEE, "");
    let judged = v.judged(&NotifyWithoutSubscription481);
    assert!(
        matches!(&judged[..], [(bob, _, Decision::Undecidable(_)), (far, _, Decision::Violated(_))]
            if bob == BOB && far == FAR),
        "{judged:?}"
    );
}
