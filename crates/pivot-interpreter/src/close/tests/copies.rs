//! What a leg owes where a deviation stated its INVITE again on another
//! branch: two transactions of one Call-ID (RFC 3261 §17.1.3), of one CSeq or
//! of two.

use super::*;

/// The CANCEL the close owes the INVITE `raw`.
pub(super) fn cancel_of(raw: &str) -> Owed {
    let SipMessage::Request(invite) = message(raw) else { panic!("a request") };
    Owed::Cancel(Box::new(invite))
}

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
    assert_eq!(owed_by_a(&entries), cancel_of(INVITE));

    let ack = copy(INVITE).replace("INVITE sip", "ACK sip").replace("1 INVITE", "1 ACK");
    entries.push((Dir::Out, ack));
    assert_eq!(unscripted(&ladder(&entries), &trigger), None);
    assert_eq!(owed_by_a(&entries), cancel_of(INVITE));
}

/// Of two INVITEs of one Call-ID that both ring, the last one is owed a CANCEL,
/// and that CANCEL settles it: the leg then waits for its final.
#[test]
fn the_last_of_two_ringing_invites_is_owed_one_cancel() {
    let second = INVITE.replace("z9hG4bK-a", "z9hG4bK-b").replace("1 INVITE", "2 INVITE");
    let mut ladder = vec![
        (Dir::Out, INVITE.to_string()),
        (Dir::In, response(180, "1 INVITE")),
        (Dir::Out, second.clone()),
        (Dir::In, response(180, "2 INVITE")),
    ];
    assert_eq!(leg(&ladder), cancel_of(&second));
    ladder.push((Dir::Out, second.replace("INVITE", "CANCEL")));
    assert_eq!(leg(&ladder), Owed::AwaitFinal);
}
