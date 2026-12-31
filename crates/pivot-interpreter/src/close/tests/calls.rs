//! What a leg owes where its ladder holds a call beside its own.

use super::*;

/// `text` under another Call-ID, as a deviation states it.
fn beside(text: &str) -> String {
    text.replace("call-a", "call-b")
}

/// What leg A, whose own call is `call-a`, owes over `entries`.
fn owed_by_a(entries: &[(Dir, String)]) -> Owed {
    let entries: Vec<_> = entries.iter().map(|(d, r)| (*d, r.clone(), false)).collect();
    let own = |_: &str| Some("call-a".to_string());
    obligations(&record(&entries), own, Teardown::Opener).remove("A").expect("the leg was recorded")
}

fn answered() -> Vec<(Dir, String)> {
    vec![
        (Dir::Out, INVITE.to_string()),
        (Dir::In, response(200, "1 INVITE")),
        (Dir::Out, request("ACK", "1 ACK")),
    ]
}

/// The dialog a stated INVITE opened is the document's to end; the leg's own
/// is still its to.
#[test]
fn a_call_beside_the_leg_s_owes_no_bye_and_hides_none() {
    let mut ladder = answered();
    ladder.push((Dir::Out, beside(INVITE)));
    ladder.push((Dir::In, beside(&response(200, "1 INVITE"))));
    assert_eq!(owed_by_a(&ladder), Owed::Bye);

    ladder.push((Dir::Out, request("BYE", "2 BYE")));
    ladder.push((Dir::In, response(200, "2 BYE")));
    assert_eq!(owed_by_a(&ladder), Owed::Nothing);

    ladder.push((Dir::Out, beside(&request("ACK", "1 ACK"))));
    assert_eq!(owed_by_a(&ladder), Owed::Nothing);
}

/// A refusal is acknowledged whichever call it refuses (RFC 3261 §17.1.1.3),
/// the leg's own acts first.
#[test]
fn a_refusal_of_a_call_beside_the_leg_s_is_acknowledged() {
    let mut ladder = answered();
    ladder.push((Dir::Out, beside(INVITE)));
    ladder.push((Dir::In, beside(&response(486, "1 INVITE"))));
    assert_eq!(owed_by_a(&ladder), Owed::Bye);

    ladder.push((Dir::Out, request("BYE", "2 BYE")));
    ladder.push((Dir::In, response(200, "2 BYE")));
    let Owed::Ack(refusal) = owed_by_a(&ladder) else { panic!("the ACK of the 486") };
    assert_eq!((refusal.status(), refusal.call_id().as_str()), (486, "call-b"));
}

/// The peer's BYE of another call, answered, ends none of the leg's.
#[test]
fn a_bye_of_a_call_beside_the_leg_s_leaves_its_own_to_send() {
    let bye = [(Dir::In, request("BYE", "7 BYE")), (Dir::Out, reply(200, "7 BYE"))];
    let mut entries = answered();
    let moot = |entries: &[(Dir, String)]| {
        close::bye_moot(&CustomParser::built(), &ladder(entries), "call-a")
    };
    entries.extend(bye.iter().map(|(dir, text)| (*dir, beside(text))));
    assert!(!moot(&entries));
    entries.extend(bye);
    assert!(moot(&entries));
}

/// Two INVITEs of one CSeq are two transactions, each awaiting its own final.
#[test]
fn the_final_of_one_call_leaves_the_other_s_invite_awaited() {
    let awaited = pending_invites(&ladder(&[
        (Dir::Out, INVITE.to_string()),
        (Dir::Out, beside(INVITE)),
        (Dir::In, beside(&response(486, "1 INVITE"))),
    ]));
    let calls: Vec<_> = awaited.iter().map(|invite| invite.call_id.as_str()).collect();
    assert_eq!(calls, ["call-a"]);
}
