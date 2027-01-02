//! The refusals charged to the B2BUA and the causes that excuse one, read on
//! a call it relays between the caller `A` (192.0.2.1) and the callee `C`
//! (192.0.2.3).

use std::net::SocketAddr;

use callfuzz::stamp::Requester;
use callfuzz::Drawn;
use layer_harness::Stamped;
use sip_net::{RecvDisposition, UdpPacket};
use sip_net_testkit::{SignalingNetworkEvent, WireStamp};

use super::{refused, Unrelayed};

const A: &str = "192.0.2.1:5060";
const B2BUA: &str = "192.0.2.2:5060";
const C: &str = "192.0.2.3:5060";
/// The target of a transfer.
const D: &str = "192.0.2.4:5060";

/// `start` sent from `src` to `dst` on the leg `leg`, whose From tag is `f`
/// and To tag `t`, in the transaction `cseq`, with the rows `rows`.
fn sent(src: &str, dst: &str, start: &str, (leg, t): (&str, &str), cseq: &str, rows: &str) -> Step {
    let to = if t.is_empty() { String::new() } else { format!(";tag={t}") };
    let branch = cseq.split(' ').next().unwrap();
    let raw = format!(
        "{start}\r\nVia: SIP/2.0/UDP host;branch=z9hG4bK-{leg}-{branch}\r\n\
         From: <sip:f@host>;tag=f\r\nTo: <sip:t@host>{to}\r\nCall-ID: {leg}@host\r\n\
         CSeq: {cseq}\r\n{rows}Content-Length: 0\r\n\r\n"
    );
    (src.to_string(), dst.parse().unwrap(), raw)
}

type Step = (String, SocketAddr, String);

fn request(src: &str, dst: &str, leg: (&str, &str), cseq: &str) -> Step {
    let method = cseq.split(' ').nth(1).unwrap();
    sent(src, dst, &format!("{method} sip:t@host SIP/2.0"), leg, cseq, "")
}

fn answer(src: &str, dst: &str, status: u16, leg: (&str, &str), cseq: &str) -> Step {
    sent(src, dst, &format!("SIP/2.0 {status} Reason"), leg, cseq, "")
}

/// The caller's dialog and the callee's, both answered 200.
fn answered() -> Vec<Step> {
    vec![
        request(A, B2BUA, ("a", ""), "1 INVITE"),
        request(B2BUA, C, ("c", ""), "1 INVITE"),
        answer(C, B2BUA, 200, ("c", "ct"), "1 INVITE"),
        answer(B2BUA, A, 200, ("a", "at"), "1 INVITE"),
    ]
}

/// The events of one datagram: it leaves its sender and reaches its taker.
fn recorded(at_ms: u64, (src, to, raw): Step) -> [Stamped<SignalingNetworkEvent>; 2] {
    let raw = raw.into_bytes();
    let packet = UdpPacket::unparsed(raw.clone(), src.parse().unwrap(), None);
    let wire = WireStamp::of_bytes(&raw);
    let received = SignalingNetworkEvent::RecvItem {
        bind_key: to.to_string(),
        packet,
        disposition: RecvDisposition::Delivered,
        wire,
    };
    let sent = SignalingNetworkEvent::SendCalled { bind_key: src, to, msg: raw };
    [sent, received].map(|event| Stamped { event, seq: at_ms, at_ms })
}

/// What the net finds on the messages `steps`, one per millisecond, under the
/// draw `drawn`.
fn judged(steps: Vec<Step>, drawn: Option<&Drawn>) -> Option<Unrelayed> {
    let events: Vec<Stamped<SignalingNetworkEvent>> =
        (0..).zip(steps).flat_map(|(at, step)| recorded(at, step)).collect();
    refused(&events, B2BUA.parse().unwrap(), A.parse().unwrap(), drawn, &[])
}

fn with(more: impl IntoIterator<Item = Step>) -> Vec<Step> {
    answered().into_iter().chain(more).collect()
}

/// The caller's INFO refused `status` by the B2BUA, `between` after it left.
fn info_refused(status: u16, between: Vec<Step>) -> Vec<Step> {
    let info = request(A, B2BUA, ("a", "at"), "2 INFO");
    let refusal = answer(B2BUA, A, status, ("a", "at"), "2 INFO");
    with([info].into_iter().chain(between).chain([refusal]))
}

/// A mid-call INFO the B2BUA answers itself is charged, whether it relayed
/// the request or not.
#[test]
fn a_refusal_no_peer_gave_is_charged() {
    let party = A.parse().unwrap();
    let charged = |code| Some(Unrelayed { party, method: "INFO".into(), code });
    assert_eq!(judged(info_refused(500, vec![]), None), charged(500));
    assert_eq!(judged(info_refused(481, vec![]), None), charged(481));
    let answered_200 = vec![
        request(B2BUA, C, ("c", "ct"), "2 INFO"),
        answer(C, B2BUA, 200, ("c", "ct"), "2 INFO"),
    ];
    assert_eq!(judged(info_refused(500, answered_200), None), charged(500));
}

/// The callee's own refusal relayed is hers, of its own code and method alone.
#[test]
fn the_peer_s_own_refusal_relayed_is_not() {
    let peer = |status, cseq| vec![answer(C, B2BUA, status, ("c", "ct"), cseq)];
    assert_eq!(judged(info_refused(500, peer(500, "2 INFO")), None), None);
    assert!(judged(info_refused(500, peer(415, "2 INFO")), None).is_some());
    assert!(judged(info_refused(500, peer(500, "2 OPTIONS")), None).is_some());
}

/// A refusal the draw asks for passes on the side it names alone.
#[test]
fn a_drawn_refusal_passes_on_its_side() {
    let asked = |side| Drawn {
        seed: 1,
        call_id: "a@host".into(),
        desc: String::new(),
        refusals: vec![(side, "INFO", 420, None)],
        unanswered: Vec::new(),
        final_within: None,
    };
    assert_eq!(judged(info_refused(420, vec![]), Some(&asked(Requester::Caller))), None);
    assert!(judged(info_refused(420, vec![]), Some(&asked(Requester::Callee))).is_some());
}

/// A 481 passes on a dialog a BYE ended or that never was, and not on one
/// whose peer leg alone is over; a 487 passes there too.
#[test]
fn a_request_on_no_live_dialog_may_draw_a_481() {
    let own_bye = vec![request(B2BUA, A, ("a", "at"), "9 BYE")];
    assert_eq!(judged(info_refused(481, own_bye), None), None);
    let peer_bye = || vec![request(C, B2BUA, ("c", "ct"), "9 BYE")];
    assert!(judged(info_refused(481, peer_bye()), None).is_some());
    assert_eq!(judged(info_refused(487, peer_bye()), None), None);
    let unknown = with([
        request(A, B2BUA, ("a", "none"), "2 INFO"),
        answer(B2BUA, A, 481, ("a", "none"), "2 INFO"),
    ]);
    assert_eq!(judged(unknown, None), None);
}

/// The INVITE's own refusal ends its early dialog: a 481 to a request on it
/// passes after that final, and not before.
#[test]
fn a_refused_invite_ends_its_early_dialog() {
    let early = |refused: bool| {
        let mut steps = vec![
            request(A, B2BUA, ("a", ""), "1 INVITE"),
            answer(B2BUA, A, 180, ("a", "at"), "1 INVITE"),
            request(A, B2BUA, ("a", "at"), "2 INFO"),
        ];
        steps.extend(refused.then(|| answer(B2BUA, A, 486, ("a", "at"), "1 INVITE")));
        steps.push(answer(B2BUA, A, 481, ("a", "at"), "2 INFO"));
        steps
    };
    assert_eq!(judged(early(true), None), None);
    assert!(judged(early(false), None).is_some());
}

/// The first destination's refusal takes its early dialog with it: a 481 to a
/// request on it passes, the second destination's answer on another dialog
/// come or not. On the dialog a 2xx confirmed, that refusal excuses nothing.
#[test]
fn a_destination_s_refusal_ends_its_early_dialog_alone() {
    let refused = |answered_on: Option<&str>| {
        let mut steps = vec![
            request(A, B2BUA, ("a", ""), "1 INVITE"),
            request(B2BUA, C, ("c", ""), "1 INVITE"),
            answer(C, B2BUA, 180, ("c", "ct"), "1 INVITE"),
            answer(B2BUA, A, 180, ("a", "at"), "1 INVITE"),
            answer(C, B2BUA, 503, ("c", "ct"), "1 INVITE"),
            request(B2BUA, D, ("d", ""), "1 INVITE"),
        ];
        steps.extend(answered_on.into_iter().flat_map(|tag| {
            [
                answer(D, B2BUA, 200, ("d", "dt"), "1 INVITE"),
                answer(B2BUA, A, 200, ("a", tag), "1 INVITE"),
            ]
        }));
        steps.push(request(A, B2BUA, ("a", "at"), "2 INFO"));
        steps.push(answer(B2BUA, A, 481, ("a", "at"), "2 INFO"));
        judged(steps, None)
    };
    assert_eq!(refused(None), None);
    assert_eq!(refused(Some("other")), None);
    assert!(refused(Some("at")).is_some());
}

/// What the net finds on the caller's re-INVITE refused `status` with the rows
/// `rows`, `before` having crossed the answered call first.
fn change_refused(status: u16, rows: &str, before: Vec<Step>) -> Option<Unrelayed> {
    let start = format!("SIP/2.0 {status} Reason");
    let mut steps = with([request(A, B2BUA, ("a", "at"), "1 ACK")]);
    steps.push(request(B2BUA, C, ("c", "ct"), "1 ACK"));
    steps.extend(before);
    steps.push(request(A, B2BUA, ("a", "at"), "2 INVITE"));
    steps.push(sent(B2BUA, A, &start, ("a", "at"), "2 INVITE", rows));
    judged(steps, None)
}

/// A re-INVITE is refused 491, or 500 with a Retry-After, over a session
/// change still open: one with no final, or a 2xx not acknowledged yet.
#[test]
fn a_session_change_over_an_open_one_may_be_refused() {
    let unanswered = || vec![request(C, B2BUA, ("c", "ct"), "5 INVITE")];
    let unacknowledged = || {
        let answer = answer(B2BUA, C, 200, ("c", "ct"), "5 INVITE");
        unanswered().into_iter().chain([answer]).collect::<Vec<_>>()
    };
    assert_eq!(change_refused(491, "", unanswered()), None);
    assert_eq!(change_refused(491, "", unacknowledged()), None);
    assert_eq!(change_refused(500, "Retry-After: 3\r\n", unanswered()), None);
    assert!(change_refused(500, "", unanswered()).is_some());
}

/// A copy of the refusal re-sent once the other change closed is the refusal
/// already judged.
#[test]
fn a_repeated_refusal_is_judged_as_it_first_left() {
    let refusal = || answer(B2BUA, A, 491, ("a", "at"), "2 INVITE");
    let steps = with([
        request(C, B2BUA, ("c", "ct"), "5 INVITE"),
        request(A, B2BUA, ("a", "at"), "2 INVITE"),
        refusal(),
        answer(B2BUA, C, 491, ("c", "ct"), "5 INVITE"),
        request(A, B2BUA, ("a", "at"), "1 ACK"),
        request(B2BUA, C, ("c", "ct"), "1 ACK"),
        refusal(),
    ]);
    assert_eq!(judged(steps, None), None);
}

/// With no other change open, a 491 or a 500 with a Retry-After is the
/// B2BUA's own refusal.
#[test]
fn a_session_change_refused_over_none_is_charged() {
    let closed = || {
        vec![
            request(C, B2BUA, ("c", "ct"), "5 INVITE"),
            answer(B2BUA, C, 200, ("c", "ct"), "5 INVITE"),
            request(C, B2BUA, ("c", "ct"), "5 ACK"),
            request(C, B2BUA, ("c", "ct"), "6 UPDATE"),
            answer(B2BUA, C, 200, ("c", "ct"), "6 UPDATE"),
        ]
    };
    assert!(change_refused(491, "", vec![]).is_some());
    assert!(change_refused(491, "", closed()).is_some());
    assert!(change_refused(500, "Retry-After: 3\r\n", closed()).is_some());
}

/// A transferor's request may draw a 500 with a Retry-After once the B2BUA
/// re-INVITEs the target of its accepted REFER, and no other refusal: the
/// B2BUA's BYE is still to come on that dialog. Before that re-INVITE, one
/// relayed to the other party included, or from the other party, the 500 is
/// charged.
#[test]
fn a_transferor_s_request_may_be_held_off_while_the_others_are_joined() {
    let on = ("c", "ct");
    let later = "Retry-After: 1\r\n";
    let relayed = || vec![request(B2BUA, A, ("a", "at"), "7 INVITE")];
    let invited = || {
        vec![
            request(B2BUA, D, ("d", ""), "1 INVITE"),
            answer(D, B2BUA, 200, ("d", "dt"), "1 INVITE"),
        ]
    };
    let joined = || [invited(), vec![request(B2BUA, D, ("d", "dt"), "2 INVITE")]].concat();
    let transfer = |since: Vec<Step>,
                    (party, leg): (&str, (&str, &str)),
                    status: u16,
                    rows: &str| {
        let mut steps =
            with([request(C, B2BUA, on, "2 REFER"), answer(B2BUA, C, 202, on, "2 REFER")]);
        steps.extend(since);
        steps.push(request(party, B2BUA, leg, "3 INFO"));
        steps.push(sent(B2BUA, party, &format!("SIP/2.0 {status} Reason"), leg, "3 INFO", rows));
        judged(steps, None)
    };
    assert_eq!(transfer(joined(), (C, on), 500, later), None);
    assert!(transfer(joined(), (C, on), 500, "").is_some());
    assert!(transfer(joined(), (C, on), 481, "").is_some());
    assert!(transfer(joined(), (C, on), 481, later).is_some());
    assert!(transfer(vec![], (C, on), 500, later).is_some());
    assert!(transfer(relayed(), (C, on), 500, later).is_some());
    assert!(transfer(invited(), (C, on), 500, later).is_some());
    assert!(transfer(joined(), (A, ("a", "at")), 500, later).is_some());
}

/// A BYE of another leg that came before the request left does not excuse
/// its 487.
#[test]
fn an_earlier_bye_of_another_leg_excuses_no_487() {
    let steps = with([
        request(C, B2BUA, ("c", "ct"), "9 BYE"),
        request(A, B2BUA, ("a", "at"), "2 INFO"),
        answer(B2BUA, A, 487, ("a", "at"), "2 INFO"),
    ]);
    assert!(judged(steps, None).is_some());
}
