//! A call's counters at the top of their type on a turn: none overflows. A
//! dialog's own CSeq at `i64::MAX`, which no compliant dialog reaches (RFC
//! 3261 §8.1.1.5), stays there and a relay writes it clamped; a message or
//! event count at `i64::MAX` stays there and ends the call past its limit.

use b2bua_core::turn_driver::{Driver, Step};
use sip_message::Method;

use super::*;

fn bob_dialog(call: &call::Call) -> &Dialog {
    let bob = call.b_legs.iter().find(|l| l.leg_id == "b-1").expect("bob's leg");
    bob.dialogs.confirmed().expect("bob's confirmed dialog")
}

#[test]
fn a_relay_on_a_dialog_cseq_at_its_top_does_not_overflow() {
    let driver = Driver::new();
    let mut session = crate::calls::bridged(&driver);
    let mut record = session.call().clone();
    let bob = record.b_legs.iter_mut().find(|l| l.leg_id == "b-1").expect("bob's leg");
    bob.dialogs.confirmed_mut().expect("bob's confirmed dialog").our_cseq = i64::MAX;
    session.revert_to(record);

    let turn = session.turned(Step::Sends("a", Method::Options));
    assert_eq!(turn.methods_to("b-1"), [("OPTIONS".to_string(), u32::MAX)]);
    assert_eq!(bob_dialog(session.call()).our_cseq, i64::MAX, "the dialog stays at its top");
}

/// One of a record's counts of its call's window.
type CountOf = fn(&mut call::Call) -> &mut Option<i64>;

#[test]
fn a_count_of_the_window_at_its_top_stays_there_and_ends_the_call() {
    let driver = Driver::new();
    let count: [(CountOf, _); 2] = [
        (|c| &mut c.message_count, TerminationCause::MessageCap),
        (|c| &mut c.event_count, TerminationCause::EventCap),
    ];
    for (count, cause) in count {
        let mut session = crate::calls::bridged(&driver);
        let mut record = session.call().clone();
        *count(&mut record) = Some(i64::MAX);
        session.revert_to(record);

        session.turned(Step::Sends("a", Method::Options));
        assert_eq!(*count(&mut session.call().clone()), Some(i64::MAX));
        let ended = session.call().termination.as_ref().map(|t| t.cause);
        assert_eq!(ended, Some(cause));
    }
}
