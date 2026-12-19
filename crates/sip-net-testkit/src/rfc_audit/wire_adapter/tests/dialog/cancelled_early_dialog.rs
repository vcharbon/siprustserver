//! §12.2.2 on the early dialog its caller CANCELled: a 2xx to her first BYE
//! on it, after the INVITE's non-2xx final, advises; every neighbour gates.

use super::*;

/// One message of a call between alice (the caller) and bob (the callee),
/// and whether alice sent it.
type Step = (bool, Vec<u8>);

fn alice(raw: Vec<u8>) -> Step {
    (true, raw)
}

fn bob(raw: Vec<u8>) -> Step {
    (false, raw)
}

/// `steps` as the lane of `lane` (alice or bob) records them; the other
/// party is no recorded bind.
fn on_lane(lane: &str, steps: &[Step]) -> Vec<Stamped<SignalingNetworkEvent>> {
    let at_alice = lane == ALICE;
    steps
        .iter()
        .zip(0..)
        .map(|((by_alice, raw), seq)| {
            let (lane, peer) = if at_alice { (ALICE, BOB) } else { (BOB, ALICE) };
            match by_alice == &at_alice {
                true => sent(lane, raw.clone(), peer, seq),
                false => recv(lane, raw.clone(), peer, seq),
            }
        })
        .collect()
}

/// Whether each `unknown-dialog-481` finding over `events` is advisory, in
/// report order.
fn verdicts(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<bool> {
    evaluate_rfc_findings(events)
        .into_iter()
        .filter(|f| f.rule == "unknown-dialog-481")
        .map(|f| f.advisory)
        .collect()
}

/// Alice's INVITE and bob's 180 tagged `bt`: the early dialog.
fn ringing() -> Vec<Step> {
    vec![alice(req("INVITE", "z9hG4bK-i", 1, None)), bob(resp(180, 1, "INVITE", "bt", "z9hG4bK-i"))]
}

/// Alice's CANCEL of that INVITE, bob's 200 to it and his 487, her ACK.
fn cancelled() -> Vec<Step> {
    vec![
        alice(req("CANCEL", "z9hG4bK-i", 1, None)),
        bob(resp(200, 1, "CANCEL", "bt", "z9hG4bK-i")),
        bob(resp(487, 1, "INVITE", "bt", "z9hG4bK-i")),
        alice(req("ACK", "z9hG4bK-i", 1, Some("bt"))),
    ]
}

/// Alice's request `method` on the early dialog `bt` (CSeq `cseq`) and bob's
/// `status` to it.
fn on_the_early_dialog(method: &str, branch: &str, cseq: u32, status: u16) -> Vec<Step> {
    vec![
        alice(req(method, branch, cseq, Some("bt"))),
        bob(resp(status, cseq, method, "bt", branch)),
    ]
}

/// `parts` in order, one call.
fn call(parts: &[Vec<Step>]) -> Vec<Step> {
    parts.concat()
}

/// The accepted sequence: ringing, cancelled, her BYE answered 200.
fn accepted() -> Vec<Step> {
    call(&[ringing(), cancelled(), on_the_early_dialog("BYE", "z9hG4bK-b", 2, 200)])
}

/// RFC 3261 §12.2.2 lets a UAS accept a request carrying a To tag it issued;
/// RFC 5407's callee, its early dialog ended by the CANCEL, may accept the
/// BYE. The 200 advises, on alice's lane with bob unrecorded and on bob's own.
#[test]
fn a_2xx_to_the_callers_bye_on_the_early_dialog_she_cancelled_advises() {
    assert_eq!(verdicts(&on_lane(ALICE, &accepted())), [true], "at alice's lane");
    assert_eq!(verdicts(&on_lane(BOB, &accepted())), [true], "at bob's own lane");
}

/// A To tag bob never sent on a 1xx names no early dialog of his: it gates.
#[test]
fn a_bye_naming_a_tag_no_provisional_issued_gates() {
    let other_tag = call(&[
        ringing(),
        cancelled(),
        vec![
            alice(req("BYE", "z9hG4bK-b", 2, Some("zz"))),
            bob(resp(200, 2, "BYE", "zz", "z9hG4bK-b")),
        ],
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &other_tag)), [false]);
}

/// The 200 to the CANCEL is no provisional: a tag only it carried, the 180
/// untagged, gates.
#[test]
fn a_tag_only_the_cancels_200_carried_gates() {
    let untagged_180 = call(&[
        vec![
            alice(req("INVITE", "z9hG4bK-i", 1, None)),
            bob(resp(180, 1, "INVITE", "", "z9hG4bK-i")),
        ],
        cancelled(),
        on_the_early_dialog("BYE", "z9hG4bK-b", 2, 200),
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &untagged_180)), [false]);
}

/// A CANCEL on another branch names another transaction: the INVITE was
/// never cancelled, and the BYE after its final gates.
#[test]
fn a_cancel_of_another_invite_gates() {
    let other_branch = call(&[
        ringing(),
        vec![
            alice(req("CANCEL", "z9hG4bK-x", 1, None)),
            bob(resp(200, 1, "CANCEL", "bt", "z9hG4bK-x")),
            bob(resp(487, 1, "INVITE", "bt", "z9hG4bK-i")),
            alice(req("ACK", "z9hG4bK-i", 1, Some("bt"))),
        ],
        on_the_early_dialog("BYE", "z9hG4bK-b", 2, 200),
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &other_branch)), [false]);
}

/// A CANCEL that reached bob after his 486 cancelled nothing: it gates at
/// both lanes. At alice's lane a CANCEL that crossed the 486 in flight leaves
/// before the 486 arrives, and bob's 200 to it arrives behind the final: it
/// gates too. Bob answers the CANCEL without a To tag, so that answer names
/// no dialog.
#[test]
fn a_cancel_after_or_crossing_the_final_gates() {
    let busy = bob(resp(486, 1, "INVITE", "bt", "z9hG4bK-i"));
    let cancel = alice(req("CANCEL", "z9hG4bK-i", 1, None));
    let its_200 = bob(resp(200, 1, "CANCEL", "", "z9hG4bK-i"));
    let ack = alice(req("ACK", "z9hG4bK-i", 1, Some("bt")));
    let bye = on_the_early_dialog("BYE", "z9hG4bK-b", 2, 200);
    let after = call(&[
        ringing(),
        vec![busy.clone(), ack.clone(), cancel.clone(), its_200.clone()],
        bye.clone(),
    ]);
    for lane in [ALICE, BOB] {
        assert_eq!(verdicts(&on_lane(lane, &after)), [false], "after, at {lane}");
    }
    let crossing = call(&[ringing(), vec![cancel, busy, its_200, ack], bye]);
    assert_eq!(verdicts(&on_lane(ALICE, &crossing)), [false], "crossing, at alice's lane");
}

/// A stateful proxy answers the CANCEL itself (RFC 3261 §16.10), untagged, before
/// the 486 bob sent before the CANCEL reached him: that 2xx shows nothing of bob,
/// and the BYE gates at alice's lane.
#[test]
fn a_cancel_answered_by_a_proxy_before_a_crossing_final_gates() {
    let answered_by_the_hop = call(&[
        ringing(),
        vec![
            alice(req("CANCEL", "z9hG4bK-i", 1, None)),
            bob(resp(200, 1, "CANCEL", "", "z9hG4bK-i")),
            bob(resp(486, 1, "INVITE", "bt", "z9hG4bK-i")),
            alice(req("ACK", "z9hG4bK-i", 1, Some("bt"))),
        ],
        on_the_early_dialog("BYE", "z9hG4bK-b", 2, 200),
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &answered_by_the_hop)), [false]);
}

/// Her CANCEL ended her second INVITE's early dialog `bt2`, not the first's `bt`,
/// which a 486 ended: a BYE on `bt` gates.
#[test]
fn a_bye_on_the_early_dialog_of_an_invite_she_did_not_cancel_gates() {
    let two_invites = call(&[
        ringing(),
        vec![
            bob(resp(486, 1, "INVITE", "bt", "z9hG4bK-i")),
            alice(req("ACK", "z9hG4bK-i", 1, Some("bt"))),
            alice(req("INVITE", "z9hG4bK-i2", 2, None)),
            bob(resp(180, 2, "INVITE", "bt2", "z9hG4bK-i2")),
            alice(req("CANCEL", "z9hG4bK-i2", 2, None)),
            bob(resp(200, 2, "CANCEL", "bt2", "z9hG4bK-i2")),
            bob(resp(487, 2, "INVITE", "bt2", "z9hG4bK-i2")),
            alice(req("ACK", "z9hG4bK-i2", 2, Some("bt2"))),
        ],
        on_the_early_dialog("BYE", "z9hG4bK-b", 3, 200),
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &two_invites)), [false]);
}

/// Only a 2xx advises: a 487 to the BYE gates.
#[test]
fn a_487_to_the_bye_gates() {
    let refused = call(&[ringing(), cancelled(), on_the_early_dialog("BYE", "z9hG4bK-b", 2, 487)]);
    assert_eq!(verdicts(&on_lane(ALICE, &refused)), [false]);
}

/// Only a BYE advises: an UPDATE on the ended early dialog answered 200 gates.
#[test]
fn an_update_on_the_cancelled_early_dialog_gates() {
    let update =
        call(&[ringing(), cancelled(), on_the_early_dialog("UPDATE", "z9hG4bK-u", 2, 200)]);
    assert_eq!(verdicts(&on_lane(ALICE, &update)), [false]);
}

/// The callee's BYE on the early dialog the caller cancelled, answered 200
/// by the caller: the other direction gates.
#[test]
fn the_callees_bye_answered_by_the_caller_gates() {
    let answer = format!(
        "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-cb\r\n\
             From: <{B}>;tag=bt\r\n\
             To: <{A}>;tag=at\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 BYE\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes();
    let reversed = call(&[
        ringing(),
        cancelled(),
        vec![bob(from_callee("BYE", "z9hG4bK-cb", 1)), alice(answer)],
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &reversed)), [false]);
}

/// Only her first BYE on the dialog advises: bob never answers it, and the
/// 200 to her second, fresh BYE gates like the silence before it.
#[test]
fn a_second_bye_on_the_cancelled_early_dialog_gates() {
    let twice = call(&[
        ringing(),
        cancelled(),
        vec![alice(req("BYE", "z9hG4bK-b", 2, Some("bt")))],
        on_the_early_dialog("BYE", "z9hG4bK-b2", 3, 200),
    ]);
    assert_eq!(verdicts(&on_lane(ALICE, &twice)), [false, false]);
}
