//! §12.3 under `UnknownDialog481`'s two-tag key: a non-2xx final to the
//! establishing INVITE ends every early dialog it created, whatever To tag
//! the final itself carries.

use super::*;

/// Alice's ACK of the non-2xx final tagged `tag` to her INVITE on `branch`.
fn ack(at_us: u64, branch: &str, tag: &str) -> Msg {
    req(at_us, ALICE, BOB, "ACK", B_URI, branch, 1, A_URI, B_URI, Some(tag), "")
}

/// Alice's BYE on To tag `tag` after the INVITE's final, answered 200.
fn bye_after_the_final(at_us: u64, tag: &str) -> [Msg; 2] {
    [
        in_dialog(at_us, "BYE", "z9hG4bK-b", 2, "at", tag),
        rsp_tagged(at_us + 1_000, 200, 2, "BYE", "z9hG4bK-b", Some(tag), ""),
    ]
}

/// The 487 carries another To tag than the 180: the early dialog the 180
/// created ends all the same, and a BYE on it names no dialog.
#[test]
fn a_final_tagged_apart_from_the_provisional_ends_its_early_dialog() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-i", Some("bt"), ""),
        rsp_tagged(3_000, 487, 1, "INVITE", "z9hG4bK-i", Some("bx"), ""),
        ack(4_000, "z9hG4bK-i", "bx"),
    ];
    msgs.extend(bye_after_the_final(5_000, "bt"));
    assert_eq!(hits(&UnknownDialog481, &msgs).len(), 1, "{:?}", eval(&UnknownDialog481, &msgs));
}

/// Two forks ring; the final, tagged by one, ends both early dialogs
/// (§12.1.2, §12.3): a BYE on the other fork names no dialog.
#[test]
fn a_final_ends_every_forked_early_dialog() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp_tagged(2_000, 180, 1, "INVITE", "z9hG4bK-i", Some("bt"), ""),
        rsp_tagged(2_500, 180, 1, "INVITE", "z9hG4bK-i", Some("bt2"), ""),
        rsp_tagged(3_000, 487, 1, "INVITE", "z9hG4bK-i", Some("bt"), ""),
        ack(4_000, "z9hG4bK-i", "bt"),
    ];
    msgs.extend(bye_after_the_final(5_000, "bt2"));
    assert_eq!(hits(&UnknownDialog481, &msgs).len(), 1, "{:?}", eval(&UnknownDialog481, &msgs));
}
