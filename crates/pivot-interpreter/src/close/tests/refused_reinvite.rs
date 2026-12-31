//! The teardown of a dialog whose last re-INVITE was refused: the refusal
//! leaves the dialog as it was (RFC 3261 §14.1), and its end is still owed.

use super::messages::{request, response, taken};
use super::*;

/// What the leg of `entries` owes, its call torn down by `teardown`.
fn owes(teardown: Teardown, entries: &[(Dir, String)]) -> Owed {
    let entries: Vec<_> = entries.iter().map(|(d, r)| (*d, r.clone(), false)).collect();
    obligations(&record(&entries), |_| None, teardown).remove("A").expect("the leg was recorded")
}

/// A leg that dialled, was answered, and had its own re-INVITE refused 488.
fn dialled() -> Vec<(Dir, String)> {
    vec![
        (Dir::Out, INVITE.to_string()),
        (Dir::In, response(200, "1 INVITE")),
        (Dir::Out, taken("ACK", "1 ACK", Some("b1"), "")),
        (Dir::Out, taken("INVITE", "2 INVITE", Some("b1"), "")),
        (Dir::In, response(488, "2 INVITE")),
        (Dir::Out, taken("ACK", "2 ACK", Some("b1"), "")),
    ]
}

/// A leg that answered and refused the far side's re-INVITE 488.
fn answered() -> Vec<(Dir, String)> {
    vec![
        (Dir::In, INVITE.to_string()),
        (Dir::Out, response(200, "1 INVITE")),
        (Dir::In, taken("ACK", "1 ACK", Some("b1"), "")),
        (Dir::In, taken("INVITE", "2 INVITE", Some("b1"), "")),
        (Dir::Out, response(488, "2 INVITE")),
        (Dir::In, taken("ACK", "2 ACK", Some("b1"), "")),
    ]
}

/// The leg whose INVITE was accepted closes its dialog, whichever legs start
/// the teardown.
#[test]
fn the_leg_that_dialled_byes() {
    assert_eq!(owes(Teardown::EachLeg, &dialled()), Owed::Bye);
    assert_eq!(owes(Teardown::Opener, &dialled()), Owed::Bye);
}

/// The leg that answered byes where every leg does, and otherwise waits for
/// the far side's BYE.
#[test]
fn the_leg_that_answered_byes_only_where_every_leg_does() {
    assert_eq!(owes(Teardown::EachLeg, &answered()), Owed::Bye);
    assert_eq!(owes(Teardown::Opener, &answered()), Owed::AwaitTeardown);
}

/// A leg that answered and then sent a re-INVITE the far side refused opened
/// nothing: the dialog is still the far side's to close.
#[test]
fn a_refused_re_invite_makes_no_opener_of_the_leg_that_answered() {
    let own = [
        (Dir::Out, request("INVITE", "7 INVITE")),
        (Dir::In, reply(488, "7 INVITE")),
        (Dir::Out, request("ACK", "7 ACK")),
    ];
    let entries: Vec<_> = answered().into_iter().take(3).chain(own).collect();
    assert_eq!(owes(Teardown::EachLeg, &entries), Owed::Bye);
    assert_eq!(owes(Teardown::Opener, &entries), Owed::AwaitTeardown);
}
