//! The final a CANCEL this leg took is owed (RFC 3261 §9.2): 200 while the
//! INVITE it names still has its server transaction (no final yet, or a
//! non-2xx final its ACK has not ended), 481 once that transaction is gone
//! or where it never was. The answer rides the tag of the last provisional
//! or final this leg sent that INVITE: the early dialog its final rides.

use super::*;

fn cancel(cseq: &str, to_tag: Option<&str>) -> String {
    taken("CANCEL", cseq, to_tag, "")
}

/// A response this leg sent to its INVITE under `to_tag`.
fn sent(status: u16, to_tag: &str) -> (Dir, String) {
    (Dir::Out, response(status, "1 INVITE").replace("tag=b1", &format!("tag={to_tag}")))
}

/// The INVITE answered 2xx has no server transaction left to cancel.
#[test]
fn a_cancel_after_the_invites_2xx_draws_481() {
    let raw = cancel("1 CANCEL", None);
    let ladder = ladder(&[(Dir::In, INVITE.to_string()), sent(200, "b1"), (Dir::In, raw.clone())]);
    assert_eq!(
        unscripted(&ladder, &message(&raw)),
        Some(answer_under("CANCEL", 1, None, 481, "b1"))
    );
}

/// A non-2xx final in Completed still holds the transaction: 200, and
/// nothing for the INVITE after it. Once the ACK ended it, 481.
#[test]
fn a_cancel_draws_200_while_the_reject_awaits_its_ack_and_481_after() {
    let raw = cancel("1 CANCEL", None);
    let invite = (Dir::In, INVITE.to_string());
    let completed = ladder(&[invite.clone(), sent(486, "b1"), (Dir::In, raw.clone())]);
    assert_eq!(
        unscripted(&completed, &message(&raw)),
        Some(answer_under("CANCEL", 1, None, 200, "b1"))
    );
    let ack = (Dir::In, taken("ACK", "1 ACK", Some("b1"), ""));
    let acked = ladder(&[invite, sent(486, "b1"), ack, (Dir::In, raw.clone())]);
    assert_eq!(
        unscripted(&acked, &message(&raw)),
        Some(answer_under("CANCEL", 1, None, 481, "b1"))
    );
}

/// A CANCEL naming no INVITE this leg took matches no transaction.
#[test]
fn a_cancel_naming_no_invite_taken_draws_481() {
    let raw = cancel("1 CANCEL", None);
    let ladder = ladder(&[(Dir::In, raw.clone())]);
    assert_eq!(unscripted(&ladder, &message(&raw)), Some(answer("CANCEL", 1, None, 481)));
    assert_eq!(leg(&[(Dir::In, raw)]), answer("CANCEL", 1, None, 481), "the generic close too");
}

/// Two CANCELs open: the one that arrived is the one answered, each by the
/// state of the INVITE it names. The first crossed the initial INVITE's 2xx;
/// the second cancels a re-INVITE still pending.
#[test]
fn the_cancel_taken_is_answered_not_the_first_open_one() {
    let first = cancel("1 CANCEL", None);
    let second = cancel("2 CANCEL", Some("b1"));
    let ladder = ladder(&[
        (Dir::In, INVITE.to_string()),
        sent(200, "b1"),
        (Dir::In, first.clone()),
        (Dir::In, taken("ACK", "1 ACK", Some("b1"), "")),
        (Dir::In, taken("INVITE", "2 INVITE", Some("b1"), "")),
        (Dir::In, second.clone()),
    ]);
    assert_eq!(unscripted(&ladder, &message(&second)), Some(answer("CANCEL", 2, Some("b1"), 200)));
    assert_eq!(
        unscripted(&ladder, &message(&first)),
        Some(answer_under("CANCEL", 1, None, 481, "b1"))
    );
}

/// The INVITE rang under two early tags: the 200 to the CANCEL and the 487
/// after it ride the last one, never a tag no response carried.
#[test]
fn the_cancel_and_its_487_ride_the_last_provisionals_tag() {
    let raw = cancel("1 CANCEL", None);
    let rang =
        [(Dir::In, INVITE.to_string()), sent(180, "f1"), sent(183, "f2"), (Dir::In, raw.clone())];
    assert_eq!(
        unscripted(&ladder(&rang), &message(&raw)),
        Some(answer_under("CANCEL", 1, None, 200, "f2"))
    );
    assert_eq!(leg(&rang), answer_under("CANCEL", 1, None, 200, "f2"), "the generic close too");
    let mut answered = rang.to_vec();
    answered.push((Dir::Out, response(200, "1 CANCEL").replace("tag=b1", "tag=f2")));
    assert_eq!(
        unscripted(&ladder(&answered), &message(&raw)),
        Some(answer_under("INVITE", 1, None, 487, "f2"))
    );
    assert_eq!(leg(&answered), answer_under("INVITE", 1, None, 487, "f2"), "the generic close too");
}

/// A leg holding an unanswered request that is NOT the cancelled INVITE
/// answers nothing for it: the CANCEL's own pair is the whole scope.
#[test]
fn a_cancel_answers_its_own_pair_and_no_other_request_the_leg_holds() {
    let invite = (Dir::In, INVITE.to_string());
    let options = (Dir::In, taken("OPTIONS", "9 OPTIONS", None, ""));
    let raw = cancel("1 CANCEL", None);
    let cancel = (Dir::In, raw.clone());
    let trigger = message(&raw);
    let answered = (Dir::Out, response(200, "1 CANCEL"));
    let terminated = (Dir::Out, response(487, "1 INVITE"));
    assert_eq!(
        unscripted(&ladder(&[invite.clone(), options.clone(), cancel.clone()]), &trigger),
        Some(answer("CANCEL", 1, None, 200))
    );
    assert_eq!(
        unscripted(&ladder(&[invite, options, cancel, answered, terminated]), &trigger),
        None,
        "the OPTIONS this leg holds is not the CANCEL's to answer"
    );
}
