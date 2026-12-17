//! The target refreshes a dialog keeps until its answer leaves
//! (`Dialog::note_refresh`, `Dialog::settle_refresh`): a reliable provisional
//! or a 2xx moves the target to the refresh's Contact, an error final drops
//! it (RFC 6141 §4.6); a copy replaces the refresh it repeats, and past
//! `PENDING_TARGETS_PER_DIALOG` the oldest goes (ADR-0057 §10).

use call::model::*;

const FIRST: &str = "sip:bob@192.0.2.20:5060";

fn dialog() -> Dialog {
    let mut d = Dialog::new("ours", "theirs", DialogState::Confirmed, 1);
    d.remote_target = FIRST.into();
    d
}

fn moved(n: i64) -> String {
    format!("sip:bob;moved={n}@192.0.2.20:5060")
}

#[test]
fn the_answer_that_moves_the_target_settles_the_refresh_it_answers() {
    let mut d = dialog();
    d.note_refresh(2, "UPDATE", moved(2));
    d.note_refresh(3, "INVITE", moved(3));
    d.settle_refresh(2, "UPDATE", true);
    assert_eq!(d.remote_target, moved(2));
    assert_eq!(d.pending_targets.iter().map(|p| p.cseq).collect::<Vec<_>>(), [3]);
}

#[test]
fn an_error_final_drops_the_refresh_and_keeps_the_target() {
    let mut d = dialog();
    d.note_refresh(2, "INVITE", moved(2));
    d.settle_refresh(2, "INVITE", false);
    assert_eq!(d.remote_target, FIRST);
    assert!(d.pending_targets.is_empty());
    d.settle_refresh(2, "INVITE", true);
    assert_eq!(d.remote_target, FIRST, "a settled refresh moves nothing again");
}

#[test]
fn an_answer_to_another_method_at_the_same_number_settles_nothing() {
    let mut d = dialog();
    d.note_refresh(2, "INVITE", moved(2));
    d.settle_refresh(2, "UPDATE", true);
    assert_eq!(d.remote_target, FIRST);
    assert_eq!(d.pending_targets.len(), 1);
}

#[test]
fn a_copy_replaces_its_refresh_and_the_oldest_goes_past_the_bound() {
    let mut d = dialog();
    d.note_refresh(2, "INVITE", moved(2));
    d.note_refresh(2, "INVITE", moved(20));
    assert_eq!(d.pending_targets.len(), 1);
    let past = i64::try_from(PENDING_TARGETS_PER_DIALOG).expect("a small bound") + 3;
    for cseq in 3..=past {
        d.note_refresh(cseq, "UPDATE", moved(cseq));
    }
    let kept: Vec<i64> = d.pending_targets.iter().map(|p| p.cseq).collect();
    let newest = (past + 1 - i64::try_from(PENDING_TARGETS_PER_DIALOG).expect("a small bound")
        ..=past)
        .collect::<Vec<_>>();
    assert_eq!(kept, newest);
}
