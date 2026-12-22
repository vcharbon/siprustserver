//! The call model's counters at the top of their type: the timer generation
//! wraps, a dialog's own CSeq stays.

use crate::common::representative_call;
use call::helpers::*;
use call::model::*;

fn a_id() -> DialogId {
    let a = representative_call().a_leg;
    a.dialogs.confirmed().expect("the a-leg dialog").id()
}

fn a_dialog(call: &Call) -> &Dialog {
    call.a_leg.dialogs.confirmed().expect("the a-leg dialog")
}

/// Past `u64::MAX` the generation wraps: the instance armed there and the one
/// that replaces it still differ, so a fire of the first matches nothing.
#[test]
fn the_generation_past_its_top_still_tells_instances_apart() {
    let mut call = representative_call();
    call.timer_generation = u64::MAX - 1;
    let no_answer = TimerKey::leg(TimerType::NoAnswer, "a");
    let top = arm_timer(&mut call, no_answer.clone(), 9_999);
    let wrapped = arm_timer(&mut call, no_answer.clone(), 9_999);
    assert_eq!((top.generation, wrapped.generation), (u64::MAX, 0));
    assert!(!holds_timer(&call, &no_answer, u64::MAX), "the replaced instance is gone");
    assert!(holds_timer(&call, &no_answer, 0));
}

/// A dialog's CSeq at `i64::MAX` stays there: the next request reads it as
/// its number, and the bump leaves it.
#[test]
fn the_dialog_cseq_saturates_at_its_top() {
    let mut call = representative_call();
    call.a_leg.dialogs.confirmed_mut().expect("the a-leg dialog").our_cseq = i64::MAX;
    assert_eq!(a_dialog(&call).next_cseq(), i64::MAX);
    bump_our_cseq(&mut call, "a", &a_id());
    assert_eq!(a_dialog(&call).our_cseq, i64::MAX);
}
