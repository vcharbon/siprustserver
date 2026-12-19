//! A PRACK on the early dialog a final ended, under `UnknownDialog481`: the
//! rule leaves the PRACK itself to `Prack2xxOr481`, and its answer shows no
//! dialog (§12.3, RFC 3262 §3).

use super::*;

/// The UAS answers 200 to a PRACK after its 487 ended the early dialog; the
/// caller's BYE on that dialog still names none.
#[test]
fn a_2xx_to_a_prack_after_the_final_leaves_the_early_dialog_ended() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", "RSeq: 1\r\nRequire: 100rel\r\n"),
        rsp(3_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
        req(3_500, ALICE, BOB, "ACK", B_URI, "z9hG4bK-i", 1, A_URI, B_URI, Some("bt"), ""),
        in_dialog(4_000, "PRACK", "z9hG4bK-p", 2, "at", "bt"),
        rsp(4_500, 200, 2, "PRACK", "z9hG4bK-p", ""),
        in_dialog(5_000, "BYE", "z9hG4bK-b", 3, "at", "bt"),
        rsp(5_500, 200, 3, "BYE", "z9hG4bK-b", ""),
    ];
    let f = hits(&UnknownDialog481, &msgs);
    assert_eq!(f.len(), 1, "{:?}", eval(&UnknownDialog481, &msgs));
    assert_eq!(f[0].anchor, 6, "the BYE, not the PRACK");
}
