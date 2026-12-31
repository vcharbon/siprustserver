//! What a leg owes where a deviation stated its INVITE again on another
//! branch: two transactions of one Call-ID and one CSeq (RFC 3261 §17.1.3).

use super::*;

/// `text` on the branch of the second copy.
fn copy(text: &str) -> String {
    text.replace("z9hG4bK-a", "z9hG4bK-copy")
}

fn owed_by_a(entries: &[(Dir, String)]) -> Owed {
    let entries: Vec<_> = entries.iter().map(|(d, r)| (*d, r.clone(), false)).collect();
    let own = |_: &str| Some("call-a".to_string());
    obligations(&record(&entries), own, Teardown::Opener).remove("A").expect("the leg was recorded")
}

/// The refusal of the copy is owed its ACK, and the ringing INVITE its CANCEL
/// before and after it.
#[test]
fn the_refusal_of_a_copy_leaves_the_ringing_invite_to_cancel() {
    let refusal = copy(&response(482, "1 INVITE"));
    let mut entries = vec![
        (Dir::Out, INVITE.to_string()),
        (Dir::In, response(180, "1 INVITE")),
        (Dir::Out, copy(INVITE)),
        (Dir::In, refusal.clone()),
    ];
    let trigger = message(&refusal);
    let Some(Owed::Ack(refused)) = unscripted(&ladder(&entries), &trigger) else {
        panic!("the ACK of the 482")
    };
    assert_eq!(refused.status(), 482);
    assert_eq!(owed_by_a(&entries), Owed::Cancel);

    let ack = copy(INVITE).replace("INVITE sip", "ACK sip").replace("1 INVITE", "1 ACK");
    entries.push((Dir::Out, ack));
    assert_eq!(unscripted(&ladder(&entries), &trigger), None);
    assert_eq!(owed_by_a(&entries), Owed::Cancel);
}
