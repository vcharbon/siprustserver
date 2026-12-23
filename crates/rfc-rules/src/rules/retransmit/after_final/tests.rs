//! A request copy judged against the final its sender took: what shows the
//! final was processed, what may have crossed it, and what is no copy.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, RequestCopiedAfterFinal};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::super::Obligation;
use super::RequestCopyAfterFinal;

const UAC: &str = "10.0.0.1:5060";
const UAS: &str = "10.0.0.2:5060";
const HOP: &str = "10.0.0.3:5060";
const MS: u64 = 1_000;

fn msg(at_ms: u64, src: &str, dst: &str, kind: Kind, method: &str, branch: &str) -> Msg {
    Msg {
        refused: false,
        at_us: at_ms * MS,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind,
        call_id: "c1".to_string(),
        cseq: 2,
        cseq_method: method.to_string(),
        via_branch: Some(branch.to_string()),
        from_tag: Some("fa".to_string()),
        to_tag: Some("tb".to_string()),
        head: None,
        body: None,
    }
}

fn request(at_ms: u64, method: &str, branch: &str) -> Msg {
    msg(at_ms, UAC, UAS, Kind::Request { method: method.to_string() }, method, branch)
}

/// A copy of `request`, marked as the adapter marks a repeat.
fn copy(at_ms: u64, method: &str, branch: &str) -> Msg {
    Msg { repeat: true, ..request(at_ms, method, branch) }
}

fn answer(at_ms: u64, status: u16, method: &str, branch: &str) -> Msg {
    msg(at_ms, UAS, UAC, Kind::Response { status }, method, branch)
}

/// An INVITE on CSeq 1, with no To tag.
fn invite(at_ms: u64) -> Msg {
    Msg { cseq: 1, to_tag: None, ..request(at_ms, "INVITE", "z9hG4bKi") }
}

fn invite_final(at_ms: u64, status: u16) -> Msg {
    Msg { cseq: 1, ..answer(at_ms, status, "INVITE", "z9hG4bKi") }
}

/// The ACK of a non-2xx: on the INVITE's branch.
fn ack_on_branch(at_ms: u64) -> Msg {
    Msg { cseq: 1, cseq_method: "ACK".to_string(), ..request(at_ms, "ACK", "z9hG4bKi") }
}

/// The ACK of a 2xx: its own branch.
fn ack_of_2xx(at_ms: u64) -> Msg {
    Msg { cseq: 1, cseq_method: "ACK".to_string(), ..request(at_ms, "ACK", "z9hG4bKa") }
}

/// The findings over `msgs` as recorded at `own_socket`: an endpoint's own
/// socket, or `None` for a capture's tap.
fn eval_at(msgs: &[Msg], own_socket: Option<&str>) -> Vec<Finding> {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_us = 0;
    for m in msgs {
        last_us = last_us.max(m.at_us);
        for ep in [&m.src, &m.dst] {
            let at = endpoint_last_us.entry(ep.clone()).or_default();
            *at = (*at).max(m.at_us);
        }
    }
    let own_socket = own_socket.map(str::to_string);
    let obs = Observation { last_us, endpoint_last_us, closed: true, own_socket };
    RequestCopyAfterFinal.eval(&WireView { msgs, obs: &obs })
}

/// The findings over `msgs` as the UAC's own socket recorded them.
fn eval(msgs: &[Msg]) -> Vec<Finding> {
    eval_at(msgs, Some(UAC))
}

/// The single finding of a stream recorded at `own_socket`, charged to the
/// UAC.
fn decision_at(msgs: &[Msg], own_socket: Option<&str>) -> Decision {
    let found = eval_at(msgs, own_socket);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].emitter, UAC);
    found[0].decision.clone()
}

/// The single finding, charged to `emitter`.
fn verdict_on(msgs: &[Msg], emitter: &str) -> Decision {
    let found = eval(msgs);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].emitter, emitter);
    found[0].decision.clone()
}

fn verdict(msgs: &[Msg]) -> Decision {
    verdict_on(msgs, UAC)
}

fn violated(msgs: &[Msg]) -> RequestCopiedAfterFinal {
    match verdict(msgs) {
        Decision::Violated(Evidence::RequestCopiedAfterFinal(c)) => c,
        other => panic!("expected a copy after the final, got {other:?}"),
    }
}

#[test]
fn copies_before_the_final_are_no_occasion() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), copy(500, "BYE", bye), answer(600, 200, "BYE", bye)];
    assert!(eval(&msgs).is_empty());
}

#[test]
fn a_non_invite_copy_inside_t1_of_the_final_may_have_crossed_it() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), answer(500, 200, "BYE", bye), copy(999, "BYE", bye)];
    assert!(matches!(verdict(&msgs), Decision::Undecidable(_)));
}

#[test]
fn a_non_invite_copy_t1_after_the_final_is_charged() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), answer(500, 200, "BYE", bye), copy(1_000, "BYE", bye)];
    let c = violated(&msgs);
    assert_eq!((c.request_copy_msg, c.taken_final_msg, c.taken_final_status), (2, 1, 200));
    assert_eq!((c.processed_by.as_str(), c.processed_msg), ("T1 elapsed", None));
    assert_eq!(c.copied_since_final_us, 500 * MS);
}

#[test]
fn a_later_request_of_the_sender_shows_the_final_processed() {
    let (update, info) = ("z9hG4bKu", "z9hG4bKn");
    let later = Msg { cseq: 3, ..request(110, "INFO", info) };
    let msgs = [
        request(0, "UPDATE", update),
        answer(100, 200, "UPDATE", update),
        later,
        copy(120, "UPDATE", update),
    ];
    let c = violated(&msgs);
    assert_eq!((c.processed_by.as_str(), c.processed_msg), ("a later request of its own", Some(2)));
}

/// A capture's tap is not the UAC's socket: the 200 it saw pass may never
/// have reached the UAC, whose copy 2 s later is then a legitimate Timer E
/// re-send.
#[test]
fn a_non_invite_copy_on_a_capture_is_undecidable() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), answer(500, 200, "BYE", bye), copy(2_500, "BYE", bye)];
    assert!(matches!(decision_at(&msgs, None), Decision::Undecidable(_)));
}

/// The same copy, recorded at the UAC's own socket, which took the 200.
#[test]
fn a_non_invite_copy_on_the_uacs_own_socket_is_charged() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), answer(500, 200, "BYE", bye), copy(2_500, "BYE", bye)];
    let c = match decision_at(&msgs, Some(UAC)) {
        Decision::Violated(Evidence::RequestCopiedAfterFinal(c)) => c,
        other => panic!("expected a copy after the final, got {other:?}"),
    };
    assert_eq!((c.processed_by.as_str(), c.copied_since_final_us), ("T1 elapsed", 2_000 * MS));
}

/// The UAS's socket times the copy at its arrival and the 200 at its
/// departure: it witnesses no receipt of the final by the UAC.
#[test]
fn a_non_invite_copy_on_the_uass_socket_is_undecidable() {
    let bye = "z9hG4bKb";
    let msgs = [request(0, "BYE", bye), answer(500, 200, "BYE", bye), copy(2_500, "BYE", bye)];
    assert!(matches!(decision_at(&msgs, Some(UAS)), Decision::Undecidable(_)));
}

/// A later request of the UAC's own does not show, at a tap, that the final
/// had reached it.
#[test]
fn a_later_request_on_a_capture_shows_nothing() {
    let (update, info) = ("z9hG4bKu", "z9hG4bKn");
    let msgs = [
        request(0, "UPDATE", update),
        answer(100, 200, "UPDATE", update),
        Msg { cseq: 3, ..request(110, "INFO", info) },
        copy(120, "UPDATE", update),
    ];
    let found: Vec<Finding> = eval_at(&msgs, None).into_iter().filter(|f| f.cseq == 2).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Undecidable(_)), "{found:?}");
}

/// The UAC's ACK of the final is its own proof of receipt, at any vantage.
#[test]
fn an_invite_copy_after_its_ack_is_charged_on_a_capture() {
    let msgs = [
        invite(0),
        invite_final(100, 486),
        ack_on_branch(101),
        Msg { repeat: true, ..invite(2_000) },
    ];
    let c = match decision_at(&msgs, None) {
        Decision::Violated(Evidence::RequestCopiedAfterFinal(c)) => c,
        other => panic!("expected a copy after the final, got {other:?}"),
    };
    assert_eq!((c.processed_by.as_str(), c.processed_msg), ("its ACK of the final", Some(2)));
}

/// A repeat, an ACK, or a request sent before the final shows nothing about
/// the final: the copy inside T1 stays undecidable.
#[test]
fn a_repeat_an_ack_or_an_earlier_request_shows_nothing() {
    let (update, info) = ("z9hG4bKu", "z9hG4bKn");
    let msgs = [
        request(0, "UPDATE", update),
        Msg { cseq: 3, ..request(50, "INFO", info) },
        answer(100, 200, "UPDATE", update),
        Msg { cseq: 3, ..copy(105, "INFO", info) },
        Msg { cseq: 1, cseq_method: "ACK".to_string(), ..request(110, "ACK", "z9hG4bKa") },
        copy(120, "UPDATE", update),
    ];
    let found: Vec<Finding> = eval(&msgs).into_iter().filter(|f| f.cseq == 2).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Undecidable(_)), "{found:?}");
}

#[test]
fn an_invite_copy_after_the_ack_of_its_non_2xx_is_charged() {
    let msgs = [
        invite(0),
        invite_final(100, 486),
        ack_on_branch(101),
        Msg { repeat: true, ..invite(2_000) },
    ];
    let c = violated(&msgs);
    assert_eq!((c.copied_method.as_str(), c.taken_final_status), ("INVITE", 486));
    assert_eq!((c.processed_by.as_str(), c.processed_msg), ("its ACK of the final", Some(2)));
}

#[test]
fn an_invite_copy_after_the_ack_of_its_2xx_is_charged() {
    let msgs =
        [invite(0), invite_final(100, 200), ack_of_2xx(101), Msg { repeat: true, ..invite(200) }];
    let c = violated(&msgs);
    assert_eq!((c.processed_by.as_str(), c.processed_msg), ("its ACK of the final", Some(2)));
}

/// An ACK on the INVITE's branch under another client's sent-by acknowledges
/// another transaction (RFC 3261 §17.2.3): it does not show the final processed.
#[test]
fn an_ack_under_another_sent_by_shows_no_final_processed() {
    let via = |sent_by: &str, m: Msg| {
        let head = format!("Via: SIP/2.0/UDP {sent_by};branch=z9hG4bKi\r\n\r\n");
        Msg { head: Some(head.into_bytes()), ..m }
    };
    let copied_after_an_ack_from = |acker: &str| {
        let copied = Msg { repeat: true, ..invite(700) };
        verdict(&[
            via(UAC, invite(0)),
            via(UAC, invite_final(500, 486)),
            via(acker, ack_on_branch(600)),
            via(UAC, copied),
        ])
    };
    assert!(matches!(copied_after_an_ack_from("10.0.0.9:5060"), Decision::Compliant));
    assert!(matches!(copied_after_an_ack_from(UAC), Decision::Violated(_)));
}

/// However long after the final: an INVITE's UAC is judged by its own ACK.
#[test]
fn an_invite_copy_before_the_ack_crossed_the_final() {
    let msgs = [
        invite(0),
        invite_final(100, 486),
        Msg { repeat: true, ..invite(2_000) },
        ack_on_branch(2_001),
    ];
    assert!(matches!(verdict(&msgs), Decision::Compliant));
}

#[test]
fn ack_and_cancel_copies_are_no_occasion() {
    let cancel =
        Msg { cseq: 1, cseq_method: "CANCEL".to_string(), ..request(50, "CANCEL", "z9hG4bKi") };
    let msgs = [
        invite(0),
        cancel.clone(),
        answer(60, 200, "CANCEL", "z9hG4bKi"),
        Msg { cseq: 1, ..answer(70, 487, "INVITE", "z9hG4bKi") },
        ack_on_branch(71),
        Msg { at_us: 2_000 * MS, repeat: true, ..cancel },
        Msg { repeat: true, ..ack_on_branch(2_000) },
    ];
    assert!(eval(&msgs).is_empty(), "{:?}", eval(&msgs));
}

#[test]
fn the_same_cseq_on_a_new_branch_is_a_new_transaction() {
    let msgs = [
        request(0, "BYE", "z9hG4bKb"),
        answer(100, 408, "BYE", "z9hG4bKb"),
        request(2_000, "BYE", "z9hG4bKc"),
    ];
    assert!(eval(&msgs).is_empty(), "{:?}", eval(&msgs));
}

/// A hop that took the request and passes a copy on after the final went
/// through it is not the UAC that copied it.
#[test]
fn a_forwarded_copy_is_undecidable() {
    let (up, down) = ("z9hG4bKup", "z9hG4bKdown");
    let hop =
        |at_ms, src: &str, dst: &str, kind, branch: &str| msg(at_ms, src, dst, kind, "BYE", branch);
    let bye = || Kind::Request { method: "BYE".to_string() };
    let ok = || Kind::Response { status: 200 };
    let msgs = [
        hop(0, UAC, HOP, bye(), up),
        hop(1, HOP, UAS, bye(), down),
        hop(100, UAS, HOP, ok(), down),
        hop(101, HOP, UAC, ok(), up),
        Msg { repeat: true, ..hop(1_500, UAC, HOP, bye(), up) },
        Msg { repeat: true, ..hop(1_501, HOP, UAS, bye(), down) },
    ];
    let found: Vec<Finding> = eval(&msgs).into_iter().filter(|f| f.emitter == HOP).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Undecidable(_)), "{found:?}");
}

/// The peer's own request on the same CSeq number carries the peer's From
/// tag: taking it does not make the sender a hop.
#[test]
fn a_crossing_request_of_the_peer_does_not_make_a_hop() {
    let bye = "z9hG4bKb";
    let peers = Msg {
        from_tag: Some("tb".to_string()),
        to_tag: Some("fa".to_string()),
        ..msg(10, UAS, UAC, Kind::Request { method: "BYE".to_string() }, "BYE", "z9hG4bKp")
    };
    let msgs =
        [request(0, "BYE", bye), peers, answer(500, 200, "BYE", bye), copy(1_500, "BYE", bye)];
    let found: Vec<Finding> = eval(&msgs).into_iter().filter(|f| f.emitter == UAC).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Violated(_)), "{found:?}");
}
