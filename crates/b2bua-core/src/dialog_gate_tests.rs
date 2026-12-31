//! The dialog gate's table (ADR-0041): which dialog state takes which request,
//! what a caller-facing dialog the caller was never shown names, the 420 to a
//! request requiring an option tag this stack does not understand, and a
//! callee's 1xx past its INVITE's final.

use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState, Dialog, DialogEnd, DialogState, EndingBy};
use sip_message::header::{HeaderName, HeaderValue};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use super::{admission, note_in_order, request_verdict, verdict, Admission, Verdict};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};

/// The caller's tag for the in-dialog requests below: the From-tag of `invite`.
const CALLER_TAG: &str = "alicetag";

fn dialog(state: DialogState) -> Dialog {
    Dialog::new("ours", CALLER_TAG, state, 1)
}

/// A retired dialog; `Some(settled)`: this stack released it with a BYE,
/// its record open until that BYE settled.
fn retired(release: Option<bool>) -> Dialog {
    let bye = call::RequestRecord::own(
        "BYE",
        2,
        call::SentRequest {
            branch: "z9hG4bK-release".into(),
            image: Vec::new(),
            destination: call::HostPort { host: "10.0.0.2".into(), port: 5070 },
        },
        32_000,
        Default::default(),
    );
    let mut d = dialog(DialogState::Retired);
    if release == Some(false) {
        d.requests.push(bye);
    }
    d
}

const METHODS: [Method; 12] = [
    Method::Invite,
    Method::Bye,
    Method::Options,
    Method::Prack,
    Method::Info,
    Method::Message,
    Method::Notify,
    Method::Update,
    Method::Refer,
    Method::Subscribe,
    Method::Publish,
    Method::Ack,
];

/// What `d` makes of each method.
fn row(d: &Dialog) -> Vec<(Method, Admission)> {
    METHODS
        .into_iter()
        .map(|m| {
            let a = admission(Some(d), &m);
            (m, a)
        })
        .collect()
}

/// The methods `d` makes `admission` of.
fn methods(d: &Dialog, wanted: Admission) -> Vec<Method> {
    row(d).into_iter().filter(|(_, a)| *a == wanted).map(|(m, _)| m).collect()
}

#[test]
fn a_live_dialog_passes_every_request() {
    for state in [DialogState::Early, DialogState::Confirmed] {
        assert_eq!(methods(&dialog(state.clone()), Admission::Pass), METHODS.to_vec(), "{state:?}");
    }
}

#[test]
fn an_ending_dialog_takes_the_crossing_bye_absorbs_reports_and_terminates_the_rest() {
    let ending = [
        dialog(DialogState::Ending(EndingBy::Bye)),
        dialog(DialogState::Ending(EndingBy::Cancel)),
        retired(Some(false)),
    ];
    for d in &ending {
        let state = &d.state;
        let passed: Vec<_> = methods(d, Admission::Pass);
        assert_eq!(
            passed.iter().filter(|m| **m != Method::Ack).collect::<Vec<_>>(),
            [&Method::Bye, &Method::Prack],
            "{state:?}: the crossing BYE and the PRACK reach their rules"
        );
        assert_eq!(
            methods(d, Admission::Absorb),
            [Method::Options, Method::Info, Method::Message, Method::Notify],
            "{state:?}: answered 200 by the gate"
        );
        assert_eq!(
            methods(d, Admission::Terminate),
            [Method::Invite, Method::Update, Method::Refer, Method::Subscribe, Method::Publish],
            "{state:?}: answered 487 (RFC 3261 §21.4.25)"
        );
    }
}

#[test]
fn an_ended_or_retired_dialog_refuses_all_but_its_table_exceptions() {
    let refused_but = |d: Dialog, taken: &[Method]| {
        for (method, admission) in row(&d) {
            let expected =
                if taken.contains(&method) { Admission::Pass } else { Admission::Refuse };
            assert_eq!(admission, expected, "{:?} {method}", d.state);
        }
    };
    let by_our_bye = |final_status| dialog(DialogState::Ended(DialogEnd::OurBye { final_status }));
    refused_but(dialog(DialogState::Ended(DialogEnd::Rejected(487))), &[Method::Prack]);
    refused_but(dialog(DialogState::Ended(DialogEnd::PeerBye)), &[Method::Ack]);
    refused_but(by_our_bye(Some(200)), &[Method::Ack]);
    refused_but(by_our_bye(None), &[Method::Ack]);
    refused_but(retired(None), &[Method::Prack]);
    refused_but(retired(Some(true)), &[Method::Prack]);
    assert_eq!(admission(None, &Method::Bye), Admission::Refuse, "no dialog takes nothing");
}

/// A call whose caller-facing dialog `ours` is early, `shown` to the caller
/// or not.
fn call_with_caller_dialog(shown: bool) -> Call {
    let mut call = build_initial_call(
        &invite("gate"),
        src(),
        &B2buaConfig::default(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut d = dialog(DialogState::Early);
    d.shown = shown;
    d.peer_cseq = Some(1);
    call.a_leg.dialogs.insert(d);
    call.a_leg.own_tag = Some("ours".into());
    call
}

/// The caller's request of `method` and CSeq `cseq` naming the dialog `ours`;
/// a REFER names one Refer-To (RFC 3515 §2.4.1).
fn caller_request(method: Method, cseq: u32) -> SipRequest {
    let inv = invite("gate");
    let draft = inv
        .thaw()
        .with_method(method.clone())
        .set(inv.to().clone().with_tag("ours"))
        .set(sip_message::header::CSeq::new(cseq, method.clone()));
    let draft = match method {
        Method::Refer => draft.push_raw(HeaderName::ReferTo, "<sip:5550102@192.0.2.30>"),
        _ => draft,
    };
    draft.freeze().expect("an in-dialog request of the same dialog is complete")
}

/// A caller dialog never shown names nothing; an ACK naming the caller's
/// INVITE, which the record holds unanswered, is evidence of an answer the
/// record lacks (ADR-0055 §4) and passes with no dialog resolved, while one
/// naming another INVITE is dropped.
#[test]
fn a_caller_facing_dialog_the_caller_was_never_shown_names_nothing() {
    let unshown = call_with_caller_dialog(false);
    assert_eq!(request_verdict(&unshown, "a", &caller_request(Method::Info, 2)), Verdict::NoDialog);
    assert_eq!(
        request_verdict(&unshown, "a", &caller_request(Method::Ack, 1)),
        Verdict::Pass(call::helpers::Resolved::default())
    );
    assert_eq!(request_verdict(&unshown, "a", &caller_request(Method::Ack, 2)), Verdict::Drop);

    let shown = call_with_caller_dialog(true);
    let Verdict::Pass(resolved) = request_verdict(&shown, "a", &caller_request(Method::Info, 2))
    else {
        panic!("a shown early dialog takes an INFO");
    };
    assert_eq!(resolved.dialog.map(|d| d.our_tag), Some("ours".to_string()));
}

#[test]
fn a_request_below_its_dialogs_last_cseq_is_out_of_order() {
    let mut call = call_with_caller_dialog(true);
    call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog").peer_cseq = Some(5);
    assert_eq!(request_verdict(&call, "a", &caller_request(Method::Info, 4)), Verdict::OutOfOrder);
    assert!(matches!(
        request_verdict(&call, "a", &caller_request(Method::Info, 6)),
        Verdict::Pass(_)
    ));
}

/// The caller's last CSeq on `ours` once the gate passed `req`.
fn last_cseq_after(mut call: Call, req: SipRequest) -> Option<i64> {
    let Verdict::Pass(resolved) = request_verdict(&call, "a", &req) else {
        panic!("the gate passes {}", req.method());
    };
    let event = CallEvent::sip(SipMessage::Request(req), src());
    note_in_order(&mut call, "a", &resolved, &event);
    call.a_leg.dialogs.by_tags("ours", CALLER_TAG).expect("the dialog").peer_cseq
}

#[test]
fn a_request_the_gate_passes_sets_its_dialogs_last_cseq_and_an_ack_does_not() {
    let call = call_with_caller_dialog(true);
    assert_eq!(last_cseq_after(call.clone(), caller_request(Method::Info, 9)), Some(9));
    assert_eq!(last_cseq_after(call, caller_request(Method::Ack, 9)), Some(1));
}

#[test]
fn the_peers_first_refer_the_gate_passes_stays_its_dialogs_first() {
    let mut call = call_with_caller_dialog(true);
    for (req, first) in [
        (caller_request(Method::Info, 2), None),
        (caller_request(Method::Refer, 3), Some(3)),
        (caller_request(Method::Refer, 4), Some(3)),
    ] {
        let Verdict::Pass(resolved) = request_verdict(&call, "a", &req) else {
            panic!("the gate passes {}", req.method());
        };
        note_in_order(&mut call, "a", &resolved, &CallEvent::sip(SipMessage::Request(req), src()));
        let dialog = call.a_leg.dialogs.by_tags("ours", CALLER_TAG).expect("the dialog");
        assert_eq!(dialog.peer_first_refer, first);
    }
}

/// The methods this stack carries in no dialog, which it only ever refuses.
fn carried_in_no_dialog() -> [Method; 3] {
    [Method::Subscribe, Method::Publish, Method::Other("FOO".into())]
}

/// A request of a method this stack carries in no dialog reaches its rules'
/// refusal whatever its CSeq (RFC 3261 §8.2.1 before §12.2.2), and leaves its
/// dialog's last CSeq as it was.
#[test]
fn a_method_carried_in_no_dialog_is_held_to_no_order_and_numbers_nothing() {
    let mut call = call_with_caller_dialog(true);
    call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog").peer_cseq = Some(5);
    for method in carried_in_no_dialog() {
        let below = request_verdict(&call, "a", &caller_request(method.clone(), 4));
        assert!(matches!(below, Verdict::Pass(_)), "{method} below: {below:?}");
        let above = caller_request(method.clone(), 9);
        assert_eq!(last_cseq_after(call.clone(), above), Some(5), "{method} numbers nothing");
    }
}

#[test]
fn a_rejected_caller_dialog_refuses_her_bye_and_takes_her_prack() {
    let mut call = call_with_caller_dialog(true);
    call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog").state =
        DialogState::Ended(DialogEnd::Rejected(487));
    for state in [CallModelState::Terminating, CallModelState::Terminated] {
        call.state = state;
        let bye = request_verdict(&call, "a", &caller_request(Method::Bye, 2));
        assert_eq!(bye, Verdict::NoDialog, "{state:?}: the BYE names an ended dialog");
        let prack = request_verdict(&call, "a", &caller_request(Method::Prack, 2));
        assert!(matches!(prack, Verdict::Pass(_)), "{state:?}: the PRACK reaches its rules");
    }
}

#[test]
fn an_ending_dialog_answers_in_its_own_dialog_and_judges_the_order_first() {
    let mut call = call_with_caller_dialog(true);
    let d = call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog");
    d.state = DialogState::Ending(EndingBy::Bye);
    d.peer_cseq = Some(5);
    let named = |v: Verdict| match v {
        Verdict::Absorbed(r) | Verdict::Terminated(r) => r.dialog.map(|d| d.our_tag),
        other => panic!("answered by the gate, not {other:?}"),
    };
    let info = request_verdict(&call, "a", &caller_request(Method::Info, 6));
    assert!(matches!(info, Verdict::Absorbed(_)), "{info:?}");
    assert_eq!(named(info), Some("ours".to_string()));
    let update = request_verdict(&call, "a", &caller_request(Method::Update, 7));
    assert!(matches!(update, Verdict::Terminated(_)), "{update:?}");
    assert_eq!(named(update), Some("ours".to_string()));
    assert_eq!(request_verdict(&call, "a", &caller_request(Method::Info, 4)), Verdict::OutOfOrder);
    let subscribe = request_verdict(&call, "a", &caller_request(Method::Subscribe, 4));
    assert!(matches!(subscribe, Verdict::Terminated(_)), "held to no order: {subscribe:?}");
}

/// The caller's NOTIFY of CSeq `cseq` on `ours`, naming `event` and stating
/// `state`.
fn caller_notify(cseq: u32, event: &str, state: &str) -> SipRequest {
    caller_request(Method::Notify, cseq)
        .thaw()
        .push_raw(HeaderName::Event, event)
        .push_raw(HeaderName::SubscriptionState, state)
        .freeze()
        .expect("a NOTIFY with its two headers is complete")
}

/// The identity of the caller-facing dialog `ours`.
fn ours() -> call::DialogId {
    call::DialogId { our_tag: "ours".into(), peer_tag: CALLER_TAG.into() }
}

/// A call whose caller-facing dialog `ours` carried the REFERs this stack
/// relayed there numbered 3 and then 5: it is the subscriber of both.
fn call_with_refers_relayed() -> Call {
    let mut call = call_with_caller_dialog(true);
    for cseq in [3, 5] {
        let refer = call::RequestRecord::relayed("REFER", cseq, 7);
        call::helpers::add_record(&mut call, "a", &ours(), refer);
    }
    call
}

/// `call` with its caller-facing dialog `ours` ending: this stack's BYE is
/// in flight.
fn ending(mut call: Call) -> Call {
    call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog").state =
        DialogState::Ending(EndingBy::Bye);
    call
}

/// The events whose NOTIFYs an ending `call` answers 200 (`true`) or 481.
fn absorbed(call: &Call, events: &[&str]) -> Vec<(String, bool)> {
    let verdict = |event: &str| match request_verdict(
        call,
        "a",
        &caller_notify(9, event, "active;expires=60"),
    ) {
        Verdict::Absorbed(_) => true,
        Verdict::NoDialog => false,
        other => panic!("{event}: answered 200 or 481, not {other:?}"),
    };
    events.iter().map(|event| (event.to_string(), verdict(event))).collect()
}

/// A NOTIFY crossing this stack's BYE is answered 200 in the ending dialog
/// only when it reports a subscription this stack is the subscriber of there:
/// a REFER's, by that REFER's CSeq number or, with no `id`, the first REFER's
/// (RFC 3515 §2.4.6). Any other draws 481 (RFC 6665 §4.1.3).
#[test]
fn an_ending_dialog_answers_a_notify_200_only_on_a_subscription_it_holds() {
    let events = ["refer", "refer;id=3", "refer;id=5", "refer;id=4", "dialog", "presence;id=3"];
    let held = absorbed(&ending(call_with_refers_relayed()), &events);
    let expected = [true, true, true, false, false, false];
    assert_eq!(held, events.iter().map(|e| e.to_string()).zip(expected).collect::<Vec<_>>());
    let none = absorbed(&ending(call_with_caller_dialog(true)), &["refer", "dialog"]);
    assert_eq!(none, [("refer".to_string(), false), ("dialog".to_string(), false)]);
}

/// A NOTIFY stating `terminated` the gate passes ends the subscription it
/// reports; one stating `active` ends none.
#[test]
fn a_notify_stating_terminated_ends_the_subscription_it_reports() {
    let mut call = call_with_refers_relayed();
    for (cseq, state) in [(2, "active;expires=60"), (3, "terminated;reason=noresource")] {
        let req = caller_notify(cseq, "refer;id=5", state);
        let Verdict::Pass(resolved) = request_verdict(&call, "a", &req) else {
            panic!("a confirmed dialog passes the NOTIFY");
        };
        let event = CallEvent::sip(SipMessage::Request(req), src());
        note_in_order(&mut call, "a", &resolved, &event);
    }
    let after = absorbed(&ending(call), &["refer;id=5", "refer;id=3", "refer"]);
    let expected = [("refer;id=5", false), ("refer;id=3", true), ("refer", true)];
    assert_eq!(after, expected.map(|(e, held)| (e.to_string(), held)));
}

/// A NOTIFY the gate passes states whether it reports a subscription this
/// stack held when it arrived: the one stating `terminated` does, though it
/// ends that subscription; one after it, one naming no REFER of the dialog,
/// one of another package, and a REFER do not.
#[test]
fn a_passed_notify_states_whether_it_reports_a_subscription_held_on_arrival() {
    let mut call = call_with_refers_relayed();
    let mut reports = |req: SipRequest| {
        let Verdict::Pass(resolved) = request_verdict(&call, "a", &req) else {
            panic!("a confirmed dialog passes the request");
        };
        let event = CallEvent::sip(SipMessage::Request(req), src());
        note_in_order(&mut call, "a", &resolved, &event);
        resolved.reports_subscribed
    };
    let ended = "terminated;reason=noresource";
    assert!(reports(caller_notify(2, "refer;id=5", "active;expires=60")), "live");
    assert!(reports(caller_notify(3, "refer;id=5", ended)), "its terminating NOTIFY");
    assert!(!reports(caller_notify(4, "refer;id=5", ended)), "after its end");
    assert!(!reports(caller_notify(5, "refer;id=4", "active;expires=60")), "no such REFER");
    assert!(!reports(caller_notify(6, "dialog", "active;expires=60")), "another package");
    assert!(!reports(caller_request(Method::Refer, 7)), "a REFER reports none");
}

/// The final `status` to the REFER numbered 5 on `ours`, stating `refer_sub`
/// in a `Refer-Sub` if any.
fn refer_final(status: u16, refer_sub: Option<&str>) -> sip_message::SipResponse {
    let refer_sub = refer_sub.map(|v| format!("Refer-Sub: {v}\r\n")).unwrap_or_default();
    let raw = format!(
        "SIP/2.0 {status} Final\r\n\
         Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-refer\r\n\
         From: <sip:5550100@192.0.2.2>;tag=ours\r\n\
         To: <sip:5550101@192.0.2.20>;tag={CALLER_TAG}\r\n\
         Call-ID: a-call-id\r\n\
         CSeq: 5 REFER\r\n\
         Contact: <sip:5550101@192.0.2.20:5060>\r\n\
         {refer_sub}Content-Length: 0\r\n\r\n"
    );
    let SipMessage::Response(resp) = CustomParser::new().parse(raw.as_bytes()).expect("readable")
    else {
        panic!("a response");
    };
    resp
}

/// A REFER that took a 2xx opened its subscription; one refused, one whose
/// 2xx declines it (`Refer-Sub: false`, RFC 4488 §4) or one that timed out
/// opened none (RFC 3515 §2.4.4), so a NOTIFY naming it crossing this
/// stack's BYE draws 481.
#[test]
fn a_refer_refused_declined_or_timed_out_opens_no_subscription() {
    let settled = |resp: Option<sip_message::SipResponse>| {
        let mut call = call_with_refers_relayed();
        let refer = call::RequestRecord::relayed("REFER", 5, 7);
        let holder = call::helpers::RecordHolder::Dialog(ours());
        crate::rules::actions::refer_settled(&mut call, "a", &holder, &refer, resp.as_ref());
        absorbed(&ending(call), &["refer;id=5"])[0].1
    };
    assert!(settled(Some(refer_final(202, None))), "accepted");
    assert!(settled(Some(refer_final(202, Some("true")))), "accepted, subscribed");
    assert!(!settled(Some(refer_final(603, None))), "refused");
    assert!(!settled(Some(refer_final(202, Some("false")))), "declined");
    assert!(!settled(None), "timed out");
}

/// A PRACK on a retired dialog reaches its rule on the caller face, where a
/// sibling fork's answer left her provisionals owed (RFC 3262 §3), and draws
/// 481 on a dialled leg, whose losing forks share this stack's tag and were
/// shown nothing.
#[test]
fn a_prack_on_a_retired_dialog_passes_on_the_caller_face_only() {
    let mut call = call_with_caller_dialog(true);
    call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog").state =
        DialogState::Retired;
    let mut leg = call::testkit::dialled_leg("b-1", "ours");
    leg.dialogs.insert(dialog(DialogState::Retired));
    call::helpers::add_originated_b_leg(&mut call, leg, 0);

    let prack = caller_request(Method::Prack, 2);
    assert!(matches!(request_verdict(&call, "a", &prack), Verdict::Pass(_)), "caller face");
    assert_eq!(request_verdict(&call, "b-1", &prack), Verdict::NoDialog, "a losing callee fork");
}

/// The request of `method` and CSeq `cseq` with no To-tag, on the caller's
/// Call-ID.
fn tagless_request(method: Method, cseq: u32) -> SipRequest {
    let inv = invite("gate");
    inv.thaw()
        .with_method(method.clone())
        .set(sip_message::header::CSeq::new(cseq, method))
        .freeze()
        .expect("a tagless request of the same call is complete")
}

/// A call whose caller-facing dialog `ours` is shown early and whose callee
/// leg `b-1` rings on one early dialog.
fn call_with_ringing_callee() -> Call {
    let mut call = call_with_caller_dialog(true);
    let mut leg = call::testkit::dialled_leg("b-1", "ours");
    leg.dialogs.insert(dialog(DialogState::Early));
    call::helpers::add_originated_b_leg(&mut call, leg, 0);
    call
}

/// A non-INVITE request with no To-tag names no dialog (RFC 3261
/// §12.2.1.1): on a live call it draws 481 (§12.2.2) on either leg.
#[test]
fn a_tagless_non_invite_request_on_a_live_call_names_no_dialog() {
    let call = call_with_ringing_callee();
    for leg in ["a", "b-1"] {
        for method in [
            Method::Info,
            Method::Bye,
            Method::Update,
            Method::Prack,
            Method::Message,
            Method::Notify,
            Method::Refer,
        ] {
            assert_eq!(
                request_verdict(&call, leg, &tagless_request(method.clone(), 2)),
                Verdict::NoDialog,
                "{leg}: a tagless {method}"
            );
        }
    }
}

/// A CANCEL is matched by its transaction (RFC 3261 §9.1), a tagless INVITE
/// is the initial INVITE's or a merged or looped one, and a tagless ACK is
/// the initial INVITE's: each passes with no dialog resolved.
#[test]
fn a_tagless_cancel_invite_or_ack_passes_unread() {
    let call = call_with_ringing_callee();
    for (method, cseq) in [(Method::Cancel, 1), (Method::Invite, 1), (Method::Ack, 1)] {
        assert_eq!(
            request_verdict(&call, "a", &tagless_request(method.clone(), cseq)),
            Verdict::Pass(call::helpers::Resolved::default()),
            "a tagless {method}"
        );
    }
}

/// A method this stack relays in no dialog is answered by its method
/// (RFC 3261 §8.2.1), tagged or not: a tagless one passes on either leg.
#[test]
fn a_tagless_request_of_a_method_relayed_in_no_dialog_passes_unread() {
    let call = call_with_ringing_callee();
    for leg in ["a", "b-1"] {
        for method in [Method::Subscribe, Method::Publish, Method::Other("FOO".into())] {
            assert_eq!(
                request_verdict(&call, leg, &tagless_request(method.clone(), 2)),
                Verdict::Pass(call::helpers::Resolved::default()),
                "{leg}: a tagless {method}"
            );
        }
    }
}

/// A leg the record lacks — another owner dialled it — holds no dialog here:
/// its BYE draws a 481 and its ACK is dropped (RFC 3261 §12.2.2).
#[test]
fn a_request_on_a_leg_the_record_lacks_names_no_dialog() {
    let call = call_with_caller_dialog(true);
    assert_eq!(request_verdict(&call, "b-9", &caller_request(Method::Bye, 2)), Verdict::NoDialog);
    assert_eq!(request_verdict(&call, "b-9", &caller_request(Method::Ack, 1)), Verdict::Drop);
}

/// The caller's REFER of CSeq 2 naming the dialog `ours`, its Refer-To rows
/// replaced by `rows`.
fn caller_refer_stating(rows: &[&str]) -> SipRequest {
    let refer = caller_request(Method::Refer, 2).thaw().remove(&HeaderName::ReferTo);
    let refer = rows.iter().fold(refer, |r, row| r.push_raw(HeaderName::ReferTo, *row));
    refer.freeze().expect("a REFER with one Refer-To row is complete")
}

/// A REFER stating zero or several Refer-To values draws 400 (RFC 3515
/// §2.4.2) and sets no CSeq of its dialog; one stating one passes.
#[test]
fn a_refer_without_exactly_one_refer_to_value_draws_400() {
    let call = call_with_caller_dialog(true);
    let verdict = |rows: &[&str]| request_verdict(&call, "a", &caller_refer_stating(rows));
    assert_eq!(
        verdict(&["<sip:5550102@192.0.2.30>, <sip:5550103@192.0.2.40>"]).status(),
        Some(400)
    );
    assert_eq!(verdict(&[]), Verdict::BadRequest);
    assert!(matches!(verdict(&["<sip:5550102@192.0.2.30>"]), Verdict::Pass(_)));
    assert_eq!(Verdict::BadRequest.in_order(), None, "a refusal is taken on no dialog");
}

/// `req` requiring `require` of its UAS.
fn requiring(req: SipRequest, require: &str) -> SipRequest {
    req.thaw()
        .push_raw(HeaderName::Require, require)
        .freeze()
        .expect("a request with one more header is complete")
}

/// The `Unsupported` the gate's 420 states; `None` for any other verdict.
fn refusal(verdict: &Verdict) -> Option<String> {
    let Verdict::BadExtension(unsupported) = verdict else { return None };
    Some(unsupported.to_wire())
}

/// Every method this stack carries in a dialog, on either face, requiring a
/// tag it does not understand draws 420 naming only that tag (RFC 3261
/// §8.2.2.3). A SUBSCRIBE or a PUBLISH, which it does not carry, reaches its
/// rules' refusal first (§8.2.1); an ACK imposes nothing.
#[test]
fn a_request_requiring_a_tag_not_understood_draws_420_naming_only_that_tag() {
    let call = call_with_ringing_callee();
    let carried = [
        Method::Invite,
        Method::Bye,
        Method::Options,
        Method::Prack,
        Method::Info,
        Method::Message,
        Method::Notify,
        Method::Update,
        Method::Refer,
    ];
    for leg in ["a", "b-1"] {
        for method in carried.clone() {
            let understood = if method == Method::Invite { "timer" } else { "100rel" };
            let required = format!("{understood}, x-nonexistent");
            let req = requiring(caller_request(method.clone(), 2), &required);
            let verdict = request_verdict(&call, leg, &req);
            assert_eq!(verdict.status(), Some(420), "{leg}: {method}");
            assert_eq!(refusal(&verdict).as_deref(), Some("x-nonexistent"), "{leg}: {method}");
        }
        for method in [Method::Subscribe, Method::Publish, Method::Ack] {
            let req = requiring(caller_request(method.clone(), 2), "x-nonexistent");
            let verdict = request_verdict(&call, leg, &req);
            assert!(matches!(verdict, Verdict::Pass(_)), "{leg}: {method} {verdict:?}");
        }
    }
}

/// `timer` is understood on a request that negotiates the session alone (RFC
/// 4028 §7.1): an UPDATE or a re-INVITE requiring it passes, an INFO draws
/// 420 naming it.
#[test]
fn timer_is_understood_on_a_session_request_only() {
    let call = call_with_caller_dialog(true);
    for method in [Method::Update, Method::Invite] {
        let req = requiring(caller_request(method.clone(), 2), "timer");
        assert!(matches!(request_verdict(&call, "a", &req), Verdict::Pass(_)), "{method}");
    }
    let info = requiring(caller_request(Method::Info, 2), "timer");
    assert_eq!(refusal(&request_verdict(&call, "a", &info)).as_deref(), Some("timer"));
}

/// `req` stating `lines`, each a header name and its value.
fn stating(req: SipRequest, lines: &[(&str, &str)]) -> SipRequest {
    let mut thawed = req.thaw();
    for (name, value) in lines {
        thawed = thawed.push_raw(HeaderName::from(*name), *value);
    }
    thawed.freeze().expect("a request with more headers is complete")
}

/// A session refresh supporting the timer below its floor draws 422 stating
/// the floor (RFC 4028 §8.1); one without `timer`, and a request that
/// refreshes no session, pass.
#[test]
fn a_sub_floor_refresh_with_timer_draws_422_stating_the_floor() {
    let call = call_with_caller_dialog(true);
    let low = [("Supported", "timer"), ("Session-Expires", "60"), ("Min-SE", "120")];
    for method in [Method::Update, Method::Invite] {
        let req = stating(caller_request(method.clone(), 2), &low);
        assert_eq!(request_verdict(&call, "a", &req), Verdict::IntervalTooSmall(120), "{method}");
        let plain = stating(caller_request(method.clone(), 2), &[("Session-Expires", "60")]);
        assert!(matches!(request_verdict(&call, "a", &plain), Verdict::Pass(_)), "{method}");
    }
    let info = stating(caller_request(Method::Info, 2), &low);
    assert!(matches!(request_verdict(&call, "a", &info), Verdict::Pass(_)));
    assert_eq!(Verdict::IntervalTooSmall(90).status(), Some(422));
    assert_eq!(Verdict::IntervalTooSmall(90).in_order(), None, "a refusal sets no CSeq");
}

/// A re-INVITE requiring `100rel` draws 420 naming it (RFC 3262 §3): the stack
/// relays the peer's provisionals to it as they come.
#[test]
fn a_reinvite_requiring_100rel_draws_420_naming_it() {
    let call = call_with_caller_dialog(true);
    let reinvite = requiring(caller_request(Method::Invite, 2), "100rel");
    assert_eq!(refusal(&request_verdict(&call, "a", &reinvite)).as_deref(), Some("100rel"));
}

/// On a dialog this side is ending, the extension is refused before the
/// dialog's own answer (200, 487 or the crossing BYE's pass) and before the
/// order check (RFC 3261 §12.2.2 applies §8.2 first): a request below the
/// dialog's last CSeq draws 420 too, and a plain one 500.
#[test]
fn an_ending_dialog_refuses_the_extension_before_its_answer_and_the_order_check() {
    let mut call = call_with_caller_dialog(true);
    let d = call.a_leg.dialogs.by_tags_mut("ours", CALLER_TAG).expect("the dialog");
    d.state = DialogState::Ending(EndingBy::Bye);
    d.peer_cseq = Some(5);
    for method in [Method::Info, Method::Update, Method::Bye] {
        let req = requiring(caller_request(method.clone(), 6), "x-nonexistent");
        assert_eq!(request_verdict(&call, "a", &req).status(), Some(420), "{method}");
    }
    let late = requiring(caller_request(Method::Info, 4), "x-nonexistent");
    assert_eq!(request_verdict(&call, "a", &late).status(), Some(420));
    assert_eq!(request_verdict(&call, "a", &caller_request(Method::Info, 4)), Verdict::OutOfOrder);
}

/// The To-tag the callee on `b-1` rang under first.
const RING_TAG: &str = "ring-a";
/// The To-tag of a second early dialog the callee's INVITE forked to.
const FORK_TAG: &str = "fork-b";

/// The callee's 180 under To-tag `tag` to the INVITE that dialled `b-1`
/// ([`call::testkit::dialled_leg`]: From-tag `ours`, CSeq 1).
fn callee_180(tag: &str) -> SipMessage {
    callee_180_stating(tag, "")
}

/// [`callee_180`] stating `lines`, each with its line end.
fn callee_180_stating(tag: &str, lines: &str) -> SipMessage {
    let raw = format!(
        "SIP/2.0 180 Ringing\r\n\
         Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-dial\r\n\
         From: <sip:5550100@192.0.2.2>;tag=ours\r\n\
         To: <sip:5550100@192.0.2.20>;tag={tag}\r\n\
         Call-ID: b-1-call-id\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:5550100@192.0.2.20:5060>\r\n\
         {lines}Content-Length: 0\r\n\r\n"
    );
    CustomParser::new().parse(raw.as_bytes()).expect("a readable 180")
}

/// A call whose callee leg `b-1` rang under [`RING_TAG`] and whose dialling
/// INVITE took `final_status`, if any: that final ended the early dialog
/// (RFC 3261 §12.3).
fn call_with_callee_rung(final_status: Option<u16>) -> Call {
    let mut call = call_with_caller_dialog(true);
    let mut leg = call::testkit::dialled_leg("b-1", "ours");
    let state = match final_status {
        Some(status) => DialogState::Ended(DialogEnd::Rejected(status)),
        None => DialogState::Early,
    };
    leg.dialogs.insert(Dialog::new("ours", RING_TAG, state, 1));
    if let Some(status) = final_status {
        leg.outbound_invite_mut().expect("the dialling INVITE").record_final(status);
    }
    call::helpers::add_originated_b_leg(&mut call, leg, 0);
    call
}

/// What the gate makes of the callee's 180 under `tag` on `b-1` of `call`.
fn callee_180_verdict(call: &Call, tag: &str) -> Verdict {
    let event = CallEvent::sip(callee_180(tag), src());
    verdict(call, "b-1", &event, &B2buaConfig::default(), || false)
}

/// A 1xx to the dialling INVITE reaches the rules while that INVITE rings,
/// under the tag it rang under or a fork's. Once a non-2xx final ended the
/// INVITE and every early dialog it created (RFC 3261 §12.3, §13.2.2.3), a
/// late one reaches no rule, under either tag.
#[test]
fn a_callee_1xx_after_its_invites_non_2xx_final_reaches_no_rule() {
    let ringing = call_with_callee_rung(None);
    for tag in [RING_TAG, FORK_TAG] {
        let before = callee_180_verdict(&ringing, tag);
        assert!(matches!(before, Verdict::Pass(_)), "ringing, a 180 under {tag}: {before:?}");
    }
    let rejected = call_with_callee_rung(Some(603));
    let after: Vec<(&str, Verdict)> = [RING_TAG, FORK_TAG]
        .into_iter()
        .map(|tag| (tag, callee_180_verdict(&rejected, tag)))
        .collect();
    assert_eq!(
        after,
        [(RING_TAG, Verdict::LateProvisional), (FORK_TAG, Verdict::LateProvisional)],
        "after the 603, each 180 is a late provisional"
    );
}

/// On a call going away an unreliable 1xx that would open a further early
/// dialog on its leg reaches no rule. The leg's first provisional does (it
/// frees the CANCEL held for it, RFC 3261 §9.1), and so do one of a dialog
/// held and a reliable one, owed its PRACK (RFC 3262 §4).
#[test]
fn a_new_ring_on_a_call_going_away_reaches_no_rule() {
    let mut going = call_with_callee_rung(None);
    going.state = CallModelState::Terminating;
    assert_eq!(callee_180_verdict(&going, FORK_TAG), Verdict::LateProvisional);
    assert!(matches!(callee_180_verdict(&going, RING_TAG), Verdict::Pass(_)), "a dialog held");
    let reliable = callee_180_stating(FORK_TAG, "Require: 100rel\r\nRSeq: 7\r\n");
    let event = CallEvent::sip(reliable, src());
    let read = verdict(&going, "b-1", &event, &B2buaConfig::default(), || false);
    assert!(matches!(read, Verdict::Pass(_)), "a reliable one: {read:?}");
    let mut silent = call_with_caller_dialog(true);
    let leg = call::testkit::dialled_leg("b-1", "ours");
    call::helpers::add_originated_b_leg(&mut silent, leg, 0);
    silent.state = CallModelState::Terminating;
    let first = callee_180_verdict(&silent, FORK_TAG);
    assert!(matches!(first, Verdict::Pass(_)), "the leg's first: {first:?}");
}
