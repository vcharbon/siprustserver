//! The teardown of a run told to hang up: every leg ends its own dialog.

use super::messages::{request, response, taken};
use super::*;

/// What the leg of `entries` owes once told to hang up.
fn told(entries: &[(Dir, String)]) -> Owed {
    let entries: Vec<_> = entries.iter().map(|(d, r)| (*d, r.clone(), false)).collect();
    obligations(&record(&entries), |_| None, Teardown::EachLeg)
        .remove("A")
        .expect("the leg was recorded")
}

/// A leg that answered sends its own BYE, never before the ACK that confirms
/// its dialog (RFC 3261 §15), and stays open until a final answers it.
#[test]
fn a_leg_that_answered_byes_once_acknowledged_and_waits_for_the_final() {
    let invite = (Dir::In, INVITE.to_string());
    let ok = (Dir::Out, response(200, "1 INVITE"));
    assert_eq!(told(&[invite.clone(), ok.clone()]), Owed::AwaitTeardown);

    let ack = (Dir::In, taken("ACK", "1 ACK", Some("b1"), ""));
    assert_eq!(told(&[invite.clone(), ok.clone(), ack.clone()]), Owed::Bye);

    let bye = (Dir::Out, request("BYE", "7 BYE"));
    assert_eq!(told(&[invite.clone(), ok.clone(), ack.clone(), bye.clone()]), Owed::AwaitByeFinal);

    let ended = (Dir::In, response(200, "7 BYE"));
    assert_eq!(told(&[invite, ok, ack, bye, ended]), Owed::Nothing);
}
