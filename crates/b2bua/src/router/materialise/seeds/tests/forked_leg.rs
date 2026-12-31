//! The dialogs a dialled INVITE forked into share its one image: reading what a
//! call holds in flight reads that image once, whatever their number.

use insn_counter::least_of_three;

use super::*;
use crate::router::materialise::holds_cancel_on;

/// A ringing call whose dialled INVITE, a long one, drew `n` early dialogs.
fn forked(n: usize) -> Call {
    let mut handle = b_handle(B_BRANCH, 1);
    let image = String::from_utf8(handle.image).expect("text");
    let long = "X-Long: a, b, c\r\n".repeat(100);
    handle.image = image.replacen("\r\n", &format!("\r\n{long}"), 1).into_bytes();
    let mut leg = b_leg(LegState::Trying, Some(handle));
    let our_tag = leg.outbound_invite().expect("a dialled leg").our_tag.clone();
    let on_dialog = leg.dialled_on_dialog();
    leg.dialogs = (0..n)
        .map(|k| {
            let mut dialog =
                Dialog::new(our_tag.as_str(), format!("f{k}").as_str(), DialogState::Early, 1);
            dialog.sent_invite.clone_from(&on_dialog);
            dialog
        })
        .collect();
    call_with(LegState::Trying, leg)
}

/// Asserts that `op` over a leg of 100 early dialogs retires at most twice
/// what it does over one.
fn assert_one_read(name: &str, op: impl Fn(&Call)) {
    let cost = |n: usize| {
        let call = forked(n);
        least_of_three(|| op(&call)).expect("a user-space instruction counter")
    };
    let (one, many) = (cost(1), cost(100));
    assert!(many <= 2 * one, "{name}: {one} instructions for one dialog, {many} for 100");
}

#[test]
fn the_seeds_of_a_forked_leg_read_its_invite_once() {
    assert_one_read("seeds_for", |call| {
        assert_eq!(client_branches(&seeds_for(call, 0)), [B_BRANCH]);
    });
}

#[test]
fn a_branch_the_call_never_sent_reads_no_invite() {
    assert_one_read("holds_cancel_on", |call| {
        assert!(!holds_cancel_on(call, "z9hG4bK-another", 0));
    });
}
