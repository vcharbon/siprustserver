//! §12.3 at either end of a forked INVITE under `UnknownDialog481`: the
//! non-2xx final ends the early dialogs at the caller as at the callee, and
//! never one a 2xx accepted (§13.2.2.4).

use super::*;

/// Alice's ACK on `branch` of the final tagged `tag`.
fn ack(at_us: u64, branch: &str, tag: &str) -> Msg {
    req(at_us, ALICE, BOB, "ACK", B_URI, branch, 1, A_URI, B_URI, Some(tag), "")
}

/// Alice's `status` to bob's request on `branch`, From tag `ft`, To tag `tt`.
fn alice_answers(
    at_us: u64,
    status: u16,
    cseq: u32,
    method: &str,
    branch: &str,
    ft: &str,
    tt: &str,
) -> Msg {
    let mut m = rsp_tagged(at_us, status, cseq, method, branch, Some(tt), "");
    let head = String::from_utf8(m.head.take().unwrap_or_default()).unwrap_or_default();
    let from = format!("From: <{A_URI}>;tag=");
    m.head = Some(head.replace(&format!("{from}at"), &format!("{from}{ft}")).into_bytes());
    m.src = ALICE.to_string();
    m.dst = BOB.to_string();
    m.from_tag = Some(ft.to_string());
    m
}

/// One fork's 2xx accepted its dialog; a late 487 tagged by the other fork
/// ends that fork's early dialog only, so bob still knows alice's BYE.
#[test]
fn a_late_final_on_another_fork_leaves_the_accepted_dialog() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-i", Some("bt1"), ""),
        rsp_tagged(2_100, 183, 1, "INVITE", "z9hG4bK-i", Some("bt2"), ""),
        rsp_tagged(3_000, 200, 1, "INVITE", "z9hG4bK-i", Some("bt1"), ""),
        ack(3_100, "z9hG4bK-a", "bt1"),
        rsp_tagged(3_500, 487, 1, "INVITE", "z9hG4bK-i", Some("bt2"), ""),
        ack(3_600, "z9hG4bK-i", "bt2"),
        in_dialog(4_000, "BYE", "z9hG4bK-b", 2, "at", "bt1"),
        rsp_tagged(4_100, 200, 2, "BYE", "z9hG4bK-b", Some("bt1"), ""),
    ];
    let f = eval(&UnknownDialog481, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

/// Two forks ring; the 486 tagged by one ends both at the caller too, so a
/// request the other fork sends her after it names no dialog she has.
#[test]
fn the_caller_takes_no_request_on_a_fork_the_final_ended() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-i", Some("bt1"), ""),
        rsp_tagged(2_100, 180, 1, "INVITE", "z9hG4bK-i", Some("bt2"), ""),
        rsp_tagged(3_000, 486, 1, "INVITE", "z9hG4bK-i", Some("bt2"), ""),
        ack(3_100, "z9hG4bK-i", "bt2"),
        from_bob(4_000, "UPDATE", "z9hG4bK-u", 1, "bt1", "at"),
        alice_answers(4_100, 200, 1, "UPDATE", "z9hG4bK-u", "bt1", "at"),
    ];
    let f = hits(&UnknownDialog481, &msgs);
    assert_eq!(f.len(), 1, "{:?}", eval(&UnknownDialog481, &msgs));
    assert_eq!(f[0].emitter, ALICE, "the caller took the request");
}
