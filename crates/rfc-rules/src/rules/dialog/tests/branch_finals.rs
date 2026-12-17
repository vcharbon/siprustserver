//! §12.3 per INVITE transaction under `UnknownDialog481`: a caller that
//! forks on its own sends one INVITE per branch (§13.2.2.3 at a UAC), and a
//! non-2xx final on one branch ends only the early dialogs that branch's
//! provisionals created.

use super::*;

const CAROL: &str = "127.0.0.1:5072";

/// `m` moved onto the wire from `src` to `dst`.
fn between(mut m: Msg, src: &str, dst: &str) -> Msg {
    m.src = src.to_string();
    m.dst = dst.to_string();
    m
}

/// Alice's INVITE to carol on `branch`.
fn invite_carol(at_us: u64, branch: &str, cseq: u32) -> Msg {
    req(at_us, ALICE, CAROL, "INVITE", B_URI, branch, cseq, A_URI, B_URI, None, "")
}

/// Carol's `status` to alice's INVITE on `branch`, To tag `ct`.
fn carol_answers(at_us: u64, status: u16, cseq: u32, branch: &str) -> Msg {
    between(rsp_tagged(at_us, status, cseq, "INVITE", branch, Some("ct"), ""), CAROL, ALICE)
}

/// Carol's UPDATE on her early dialog with alice, and alice's 200 to it.
fn carol_updates(at_us: u64) -> [Msg; 2] {
    let update = from_bob(at_us, "UPDATE", "z9hG4bK-u", 1, "ct", "at");
    let head = String::from_utf8(update.head.clone().unwrap_or_default()).unwrap_or_default();
    let update = Msg {
        head: Some(head.replace("127.0.0.1:5070;branch", "127.0.0.1:5072;branch").into_bytes()),
        ..between(update, CAROL, ALICE)
    };
    let mut ok = between(
        rsp_tagged(at_us + 500, 200, 1, "UPDATE", "z9hG4bK-u", Some("at"), ""),
        ALICE,
        CAROL,
    );
    let head = String::from_utf8(ok.head.take().unwrap_or_default()).unwrap_or_default();
    let from = format!("From: <{A_URI}>;tag=");
    ok.head = Some(head.replace(&format!("{from}at"), &format!("{from}ct")).into_bytes());
    ok.from_tag = Some("ct".to_string());
    [update, ok]
}

/// Alice's ACK on `branch` of bob's final tagged `bt`.
fn ack_bob(at_us: u64, branch: &str, cseq: u32) -> Msg {
    req(at_us, ALICE, BOB, "ACK", B_URI, branch, cseq, A_URI, B_URI, Some("bt"), "")
}

/// Alice rings bob and carol at once; bob's 486 on his branch leaves carol's
/// early dialog, so alice knows carol's UPDATE.
#[test]
fn a_final_on_one_parallel_branch_leaves_the_other_branchs_early_dialog() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-1", ""),
        invite_carol(1_100, "z9hG4bK-2", 1),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-1", Some("bt"), ""),
        carol_answers(2_100, 180, 1, "z9hG4bK-2"),
        rsp_tagged(3_000, 486, 1, "INVITE", "z9hG4bK-1", Some("bt"), ""),
        ack_bob(3_500, "z9hG4bK-1", 1),
    ];
    msgs.extend(carol_updates(4_000));
    msgs.push(carol_answers(5_000, 200, 1, "z9hG4bK-2"));
    assert!(hits(&UnknownDialog481, &msgs).is_empty(), "{:?}", eval(&UnknownDialog481, &msgs));
}

/// Alice cancels bob and tries carol; bob's 487 arrives after carol's 180
/// and ends bob's early dialog only.
#[test]
fn a_late_final_on_a_cancelled_branch_leaves_the_next_branchs_early_dialog() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-1", ""),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-1", Some("bt"), ""),
        req(2_500, ALICE, BOB, "CANCEL", B_URI, "z9hG4bK-1", 1, A_URI, B_URI, None, ""),
        rsp_tagged(2_600, 200, 1, "CANCEL", "z9hG4bK-1", Some("bt"), ""),
        invite_carol(2_700, "z9hG4bK-2", 2),
        carol_answers(3_000, 180, 2, "z9hG4bK-2"),
        rsp_tagged(3_100, 487, 1, "INVITE", "z9hG4bK-1", Some("bt"), ""),
        ack_bob(3_200, "z9hG4bK-1", 1),
    ];
    msgs.extend(carol_updates(4_000));
    msgs.push(carol_answers(5_000, 200, 2, "z9hG4bK-2"));
    assert!(hits(&UnknownDialog481, &msgs).is_empty(), "{:?}", eval(&UnknownDialog481, &msgs));
}
