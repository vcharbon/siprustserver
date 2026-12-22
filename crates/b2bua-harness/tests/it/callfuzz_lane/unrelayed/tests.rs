//! The refusals charged to the B2BUA and the causes that excuse one, read on
//! a call it relays between the caller `A` (192.0.2.1) and the callee `C`
//! (192.0.2.3).

use std::net::SocketAddr;

use callfuzz::stamp::Requester;
use callfuzz::Drawn;
use layer_harness::Stamped;
use sip_net_testkit::SignalingNetworkEvent;

use super::{refused, Unrelayed};

const A: &str = "192.0.2.1:5060";
const B2BUA: &str = "192.0.2.2:5060";
const C: &str = "192.0.2.3:5060";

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

/// What the net finds on the messages `steps`, one per millisecond, under the
/// draw `drawn`.
fn judged(steps: Vec<Step>, drawn: Option<&Drawn>) -> Option<Unrelayed> {
    let events: Vec<Stamped<SignalingNetworkEvent>> = (0..)
        .zip(steps)
        .map(|(at, (src, to, raw))| {
            let msg = raw.into_bytes().into();
            Stamped {
                event: SignalingNetworkEvent::SendCalled { bind_key: src, to, msg },
                seq: at,
                at_ms: at,
            }
        })
        .collect();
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

/// A re-INVITE over the other side's pending one is refused 491, or 500 with
/// a Retry-After; a bare 500 is no such refusal.
#[test]
fn a_session_change_over_a_pending_one_may_be_refused() {
    let refused = |status: u16, rows: &str| {
        let start = format!("SIP/2.0 {status} Reason");
        with([
            request(A, B2BUA, ("a", "at"), "2 INVITE"),
            sent(B2BUA, A, &start, ("a", "at"), "2 INVITE", rows),
        ])
    };
    assert_eq!(judged(refused(491, ""), None), None);
    assert_eq!(judged(refused(500, "Retry-After: 3\r\n"), None), None);
    assert!(judged(refused(500, ""), None).is_some());
}
