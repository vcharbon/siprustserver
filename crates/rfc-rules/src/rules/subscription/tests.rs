//! The family's OWN semantics: which message is an occasion, what its bytes
//! settle, and when a copy is the relay of a NOTIFY its emitter took.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::Obligation;
use super::*;

const UA: &str = "127.0.0.1:5060";
const PEER: &str = "127.0.0.1:5070";
const FAR: &str = "127.0.0.1:5080";

const SIPFRAG: &str = "Content-Type: message/sipfrag;version=2.0";

/// An in-dialog `method` from `src` to `dst` on `call`, with `extra` header
/// rows and `body`.
fn sent(method: &str, (src, dst): (&str, &str), call: &str, extra: &str, body: &[u8]) -> Msg {
    let mut text = format!(
        "{method} sip:x@{dst} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {src};branch=z9hG4bK-{call}-{method}\r\n\
         From: <sip:a@h>;tag=ft\r\n\
         To: <sip:b@h>;tag=tt\r\n\
         Call-ID: {call}\r\n\
         CSeq: 2 {method}\r\n"
    );
    if !extra.is_empty() {
        text.push_str(extra);
        text.push_str("\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut head = text.into_bytes();
    head.extend_from_slice(body);
    Msg {
        refused: false,
        at_us: 1_000,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind: Kind::Request { method: method.to_string() },
        call_id: call.to_string(),
        cseq: 2,
        cseq_method: method.to_string(),
        via_branch: Some(format!("z9hG4bK-{call}-{method}")),
        from_tag: Some("ft".to_string()),
        to_tag: Some("tt".to_string()),
        head: Some(head),
        body: Some(body.to_vec()),
    }
}

/// A NOTIFY the UA sent its peer on `c1`.
fn notify(extra: &str, body: &[u8]) -> Msg {
    sent("NOTIFY", (UA, PEER), "c1", extra, body)
}

/// A REFER the UA sent its peer on `c1`.
fn refer(extra: &str) -> Msg {
    sent("REFER", (UA, PEER), "c1", extra, b"")
}

/// A refer NOTIFY stating `state`, with a closed sipfrag.
fn refer_notify(state: &str) -> Msg {
    notify(
        &format!("Event: refer\r\nSubscription-State: {state}\r\n{SIPFRAG}"),
        b"SIP/2.0 100 Trying\r\n",
    )
}

fn obs(msgs: &[Msg]) -> Observation {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_us = 0;
    for m in msgs {
        last_us = last_us.max(m.at_us);
        for ep in [&m.src, &m.dst] {
            let at = endpoint_last_us.entry(ep.clone()).or_default();
            *at = (*at).max(m.at_us);
        }
    }
    Observation { last_us, endpoint_last_us, closed: true, own_socket: None }
}

fn run(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<Finding> {
    crate::registry::judged_alone(rule, &WireView { msgs, obs: &obs(msgs) })
}

/// The one decision `rule` states on `msg` alone.
fn decide(rule: &dyn Obligation, msg: Msg) -> Decision {
    let findings = run(rule, &[msg]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    findings.into_iter().next().unwrap().decision
}

fn compliant(d: &Decision) -> bool {
    matches!(d, Decision::Compliant)
}

fn absent(d: &Decision, want: &str) -> bool {
    matches!(d, Decision::Violated(Evidence::RequiredHeaderAbsent { header, .. }) if header == want)
}

fn rejected(d: &Decision, want: &str) -> bool {
    matches!(d, Decision::Violated(Evidence::HeaderValueRejected { header, .. }) if header == want)
}

// ── refer-one-refer-to ──────────────────────────────────────────────────

#[test]
fn a_refer_with_one_refer_to_value_is_compliant() {
    assert!(compliant(&decide(&ReferOneReferTo, refer("Refer-To: <sip:c@h>"))));
    assert!(compliant(&decide(&ReferOneReferTo, refer("r: <sip:c@h?X=a,b>"))), "compact form");
    assert!(
        compliant(&decide(&ReferOneReferTo, refer("Refer-To: <sip:c@h"))),
        "one value no reader accepts is still one value"
    );
}

#[test]
fn a_refer_with_no_or_several_refer_to_values_is_violated() {
    assert!(absent(&decide(&ReferOneReferTo, refer("")), "Refer-To"));
    let two = decide(&ReferOneReferTo, refer("Refer-To: <sip:c@h>, <sip:d@h>"));
    assert!(rejected(&two, "Refer-To"), "{two:?}");
    let rows = decide(&ReferOneReferTo, refer("Refer-To: <sip:c@h>\r\nr: <sip:d@h>"));
    assert!(rejected(&rows, "Refer-To"), "two rows: {rows:?}");
}

/// A retransmission is the same act again, and a head the vantage did not
/// carry settles nothing.
#[test]
fn a_repeat_opens_nothing_and_a_headless_refer_is_undecidable() {
    let mut repeat = refer("");
    repeat.repeat = true;
    assert!(run(&ReferOneReferTo, &[repeat]).is_empty());
    let mut headless = refer("");
    headless.head = None;
    assert!(matches!(decide(&ReferOneReferTo, headless), Decision::Undecidable(_)));
}

// ── notify-event-and-state ──────────────────────────────────────────────

#[test]
fn a_notify_naming_its_package_and_a_known_state_is_compliant() {
    for state in ["active;expires=60", "pending;expires=3600", "terminated;reason=timeout"] {
        let m = notify(&format!("Event: dialog\r\nSubscription-State: {state}"), b"");
        assert!(compliant(&decide(&NotifyEventAndState, m)), "{state}");
    }
    let compact = notify("o: refer;id=3\r\nSubscription-State: active;expires=60", b"");
    assert!(compliant(&decide(&NotifyEventAndState, compact)));
}

/// One finding per NOTIFY, the Event read first.
#[test]
fn a_notify_missing_its_event_or_state_is_violated_once() {
    assert!(absent(&decide(&NotifyEventAndState, notify("", b"")), "Event"));
    let no_state = notify("Event: dialog", b"");
    assert!(absent(&decide(&NotifyEventAndState, no_state), "Subscription-State"));
    let unreadable = notify("Event: ;id=1\r\nSubscription-State: active;expires=1", b"");
    assert!(rejected(&decide(&NotifyEventAndState, unreadable), "Event"));
}

#[test]
fn a_state_outside_active_pending_terminated_is_violated() {
    let m = notify("Event: dialog\r\nSubscription-State: waiting;expires=60", b"");
    let d = decide(&NotifyEventAndState, m);
    assert!(
        matches!(
            &d,
            Decision::Violated(Evidence::HeaderValueRejected { header, value, .. })
                if header == "Subscription-State" && value == "waiting;expires=60"
        ),
        "{d:?}"
    );
    let upper = notify("Event: dialog\r\nSubscription-State: ACTIVE;expires=60", b"");
    assert!(compliant(&decide(&NotifyEventAndState, upper)), "the state compares in any case");
}

// ── subscription-state-expires ──────────────────────────────────────────

#[test]
fn an_active_or_pending_state_owes_expires() {
    for state in ["active", "pending", "pending;reason=x"] {
        let m = notify(&format!("Event: refer\r\nSubscription-State: {state}"), b"");
        let d = decide(&SubscriptionStateExpires, m);
        assert!(absent(&d, "Subscription-State;expires"), "{state}: {d:?}");
    }
    let stated = notify("Event: refer\r\nSubscription-State: pending;expires=3600", b"");
    assert!(compliant(&decide(&SubscriptionStateExpires, stated)));
    let unreadable = notify("Event: refer\r\nSubscription-State: active;expires=soon", b"");
    let d = decide(&SubscriptionStateExpires, unreadable);
    assert!(rejected(&d, "Subscription-State;expires"), "{d:?}");
}

/// Only an active or pending state is an occasion; a state that does not read
/// is the Event-and-state rule's.
#[test]
fn a_terminated_or_unreadable_state_owes_no_expires() {
    for extra in ["Subscription-State: terminated;reason=noresource", "Subscription-State: ;x", ""]
    {
        let m = notify(&format!("Event: refer\r\n{extra}"), b"");
        assert!(run(&SubscriptionStateExpires, &[m]).is_empty(), "{extra}");
    }
}

// ── refer-terminated-reason ─────────────────────────────────────────────

#[test]
fn a_terminated_refer_subscription_states_a_reason_of_any_value() {
    assert!(compliant(&decide(
        &ReferTerminatedReason,
        refer_notify("terminated;reason=noresource")
    )));
    assert!(
        compliant(&decide(&ReferTerminatedReason, refer_notify("terminated;reason=timeout"))),
        "the value is not judged"
    );
    let d = decide(&ReferTerminatedReason, refer_notify("terminated"));
    assert!(absent(&d, "Subscription-State;reason"), "{d:?}");
}

/// Only the `refer` package's terminated NOTIFY is an occasion: the package
/// compares byte by byte (RFC 6665 §8.2.1).
#[test]
fn another_package_or_state_owes_no_reason() {
    let dialog = notify("Event: dialog\r\nSubscription-State: terminated", b"");
    let cased = notify("Event: Refer\r\nSubscription-State: terminated", b"");
    for m in [dialog, cased, refer_notify("active;expires=60")] {
        assert!(run(&ReferTerminatedReason, &[m]).is_empty());
    }
}

// ── refer-notify-sipfrag ────────────────────────────────────────────────

#[test]
fn a_refer_notify_carrying_a_closed_status_line_is_compliant() {
    assert!(compliant(&decide(&ReferNotifySipfrag, refer_notify("active;expires=60"))));
    let bare_type = notify(
        "Event: refer\r\nSubscription-State: active;expires=60\r\nc: Message/Sipfrag",
        b"SIP/2.0 200 OK\r\n",
    );
    assert!(compliant(&decide(&ReferNotifySipfrag, bare_type)), "compact, any case, no parameter");
}

#[test]
fn a_refer_notify_with_an_open_status_line_or_another_type_is_violated() {
    let state = "Event: refer\r\nSubscription-State: terminated;reason=noresource";
    let open = notify(&format!("{state}\r\n{SIPFRAG}"), b"SIP/2.0 200 OK");
    let d = decide(&ReferNotifySipfrag, open);
    assert!(
        matches!(
            &d,
            Decision::Violated(Evidence::HeaderValueRejected { header, value, .. })
                if header == "message/sipfrag body" && value == "SIP/2.0 200 OK"
        ),
        "{d:?}"
    );
    let bare_lf = notify(&format!("{state}\r\n{SIPFRAG}"), b"SIP/2.0 200 OK\n");
    assert!(rejected(&decide(&ReferNotifySipfrag, bare_lf), "message/sipfrag body"));
    let empty = notify(&format!("{state}\r\n{SIPFRAG}"), b"");
    assert!(rejected(&decide(&ReferNotifySipfrag, empty), "message/sipfrag body"));
    let plain = notify(&format!("{state}\r\nContent-Type: text/plain"), b"SIP/2.0 200 OK\r\n");
    assert!(rejected(&decide(&ReferNotifySipfrag, plain), "Content-Type"));
    let untyped = notify(state, b"");
    assert!(absent(&decide(&ReferNotifySipfrag, untyped), "Content-Type"));
}

/// Another package's NOTIFY is no occasion; a refer NOTIFY whose body the
/// vantage did not carry is undecidable.
#[test]
fn only_a_refer_notify_with_a_carried_body_is_decided() {
    let dialog = notify("Event: dialog\r\nSubscription-State: active;expires=60", b"<xml/>");
    assert!(run(&ReferNotifySipfrag, &[dialog]).is_empty());
    let mut bodiless = refer_notify("active;expires=60");
    bodiless.body = None;
    assert!(matches!(decide(&ReferNotifySipfrag, bodiless), Decision::Undecidable(_)));
}

// ── the relay mark ──────────────────────────────────────────────────────

/// The NOTIFY `rows` from PEER to the UA on `c1`, then the UA's copy to FAR
/// on `copy_call`, a millisecond later.
fn relayed_pair(rows: &str, copy_rows: &str, copy_call: &str, body: &[u8]) -> Vec<Msg> {
    let took = sent("NOTIFY", (PEER, UA), "c1", rows, body);
    let mut copy = sent("NOTIFY", (UA, FAR), copy_call, copy_rows, body);
    copy.at_us = took.at_us + 1_000;
    vec![took, copy]
}

/// Each violated finding of `rule` over `msgs`, as `(emitter, relayed)`.
fn charged(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<(String, bool)> {
    run(rule, msgs).into_iter().filter(Finding::violated).map(|f| (f.emitter, f.relayed)).collect()
}

/// A B2BUA that took a NOTIFY on one leg and sent the same rows on its other
/// leg relays its sender's offence: the sender is charged, the copy marked.
#[test]
fn a_notify_passed_onto_another_call_is_marked_relayed() {
    let pending = "Event: refer\r\nSubscription-State: pending";
    let msgs = relayed_pair(pending, pending, "c2", b"");
    let want = vec![(PEER.to_string(), false), (UA.to_string(), true)];
    assert_eq!(charged(&SubscriptionStateExpires, &msgs), want);
    assert_eq!(charged(&NotifyEventAndState, &relayed_pair("", "", "c2", b"")), want);

    let terminated = "Event: refer\r\nSubscription-State: terminated";
    assert_eq!(
        charged(&ReferTerminatedReason, &relayed_pair(terminated, terminated, "c2", b"")),
        want
    );
    let sipfrag = format!("{terminated};reason=noresource\r\n{SIPFRAG}");
    let msgs = relayed_pair(&sipfrag, &sipfrag, "c2", b"SIP/2.0 200 OK");
    assert_eq!(charged(&ReferNotifySipfrag, &msgs), want);
}

/// A B2BUA restates the `id` of a relayed NOTIFY as the CSeq of the REFER on
/// its other leg (RFC 3515 §2.4.6): the copy is still its relay. A copy of
/// another package is not.
#[test]
fn a_notify_relayed_under_another_id_is_marked_relayed() {
    let taken = "Event: refer;id=1\r\nSubscription-State: pending";
    let restated = "Event: refer;id=2001\r\nSubscription-State: pending";
    let want = vec![(PEER.to_string(), false), (UA.to_string(), true)];
    let msgs = relayed_pair(taken, restated, "c2", b"");
    assert_eq!(charged(&SubscriptionStateExpires, &msgs), want);

    let own = vec![(PEER.to_string(), false), (UA.to_string(), false)];
    let other = "Event: dialog;id=1\r\nSubscription-State: pending";
    assert_eq!(charged(&SubscriptionStateExpires, &relayed_pair(taken, other, "c2", b"")), own);
}

/// A proxy forwards on the same Call-ID: a copy toward a party other than the
/// one it took the NOTIFY from is its relay.
#[test]
fn a_notify_forwarded_on_the_same_call_is_marked_relayed() {
    let pending = "Event: refer\r\nSubscription-State: pending";
    let msgs = relayed_pair(pending, pending, "c1", b"");
    let want = vec![(PEER.to_string(), false), (UA.to_string(), true)];
    assert_eq!(charged(&SubscriptionStateExpires, &msgs), want);
}

/// A NOTIFY taken once is carried onward once: a second copy of its content
/// is the emitter's own.
#[test]
fn a_notify_taken_once_excuses_one_copy() {
    let pending = "Event: refer\r\nSubscription-State: pending";
    let mut msgs = relayed_pair(pending, pending, "c2", b"");
    let mut again = msgs[1].clone();
    again.at_us += 1_000;
    msgs.push(again);
    let want = vec![(PEER.to_string(), false), (UA.to_string(), true), (UA.to_string(), false)];
    assert_eq!(charged(&SubscriptionStateExpires, &msgs), want);
}

/// The mark needs the same content, taken no later, from a party other than
/// the one the copy goes back to on the same call.
#[test]
fn a_notify_of_the_emitters_own_is_charged_to_it() {
    let pending = "Event: refer\r\nSubscription-State: pending";
    let own = vec![(PEER.to_string(), false), (UA.to_string(), false)];

    let other_rows =
        relayed_pair("Event: refer\r\nSubscription-State: pending;x=1", pending, "c2", b"");
    assert_eq!(charged(&SubscriptionStateExpires, &other_rows), own, "other rows");

    let mut later = relayed_pair(pending, pending, "c2", b"");
    later[0].at_us = later[1].at_us + 1;
    assert_eq!(charged(&SubscriptionStateExpires, &later), own, "taken after the copy left");

    let mut back = relayed_pair(pending, pending, "c1", b"");
    back[1].dst = PEER.to_string();
    assert_eq!(charged(&SubscriptionStateExpires, &back), own, "sent back to its sender");

    let sipfrag = format!("Event: refer\r\nSubscription-State: active;expires=1\r\n{SIPFRAG}");
    let mut other_body = relayed_pair(&sipfrag, &sipfrag, "c2", b"SIP/2.0 100 Trying");
    other_body[1].body = Some(b"SIP/2.0 180 Ringing".to_vec());
    other_body[1].head = sent("NOTIFY", (UA, FAR), "c2", &sipfrag, b"SIP/2.0 180 Ringing").head;
    assert_eq!(charged(&ReferNotifySipfrag, &other_body), own, "another body");
}
