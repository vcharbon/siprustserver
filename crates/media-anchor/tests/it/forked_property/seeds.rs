//! Seeds of the property that found a defect, their steps written out: a
//! later change of the draws keeps each sequence.
//!
//! - 260, 897, 898: a fork's unreliable 183 moves it to a new address while
//!   another fork's `inactive` or `recvonly` stands; the caller sends where a
//!   live early dialog lets her.
//! - 572: a dialog the cap dropped comes back and, not attached, plays under
//!   its own answer, its earlier `P-Early-Media` kept by the media rules: the
//!   returned waiver matches.
//! - 899: a dialog the cap dropped comes back before a fork answers on
//!   hold: the returned waiver matches.
//! - 911: a 183 repeats an earlier one byte for byte after another message of
//!   its dialog withdrew its claim: read again, not folded.

use b2bua::anchor::Direction::{Inactive, RecvOnly, SendOnly, SendRecv};

use super::{run, Answer, Step, Steps};

/// The seed `seed`'s steps, written out, played on the simulated relay; the
/// gating findings the returned dialogs' waivers covered.
async fn replays(seed: u64, steps: Vec<Step>) -> u64 {
    let name = format!("anchored-forked-property-written-{seed}");
    run((&name, &format!("seed {seed} written")), Steps::written(steps), |recorded| recorded).await
}

#[tokio::test(start_paused = true)]
async fn seed_260_a_fork_moves_in_force_past_an_inactive_one() {
    let steps = vec![
        Step::Unreliable { fork: 1, described: true, early_media: None, moves: false },
        Step::Reliable { fork: 0, described: true, early_media: Some(Inactive), on_prack: None },
        Step::CalleeUpdate { fork: 0, early_media: Inactive },
        Step::Unreliable { fork: 1, described: true, early_media: None, moves: true },
        Step::Unreliable { fork: 2, described: true, early_media: Some(RecvOnly), moves: false },
        Step::Reliable { fork: 1, described: false, early_media: Some(SendRecv), on_prack: None },
        Step::Reliable { fork: 2, described: false, early_media: Some(Inactive), on_prack: None },
        Step::CallerUpdate { fork: 0, early_media: Inactive },
        Step::Unreliable { fork: 2, described: true, early_media: Some(Inactive), moves: true },
        Step::Answers { fork: 2, sdp: Answer::Own },
    ];
    replays(260, steps).await;
}

#[tokio::test(start_paused = true)]
async fn seed_572_a_dialog_the_cap_dropped_returns_aside() {
    let steps = vec![
        Step::Crowd,
        Step::Reliable { fork: 0, described: false, early_media: Some(RecvOnly), on_prack: None },
        Step::Reliable { fork: 2, described: false, early_media: None, on_prack: None },
        Step::Reliable { fork: 1, described: true, early_media: Some(SendRecv), on_prack: None },
        Step::CallerUpdate { fork: 2, early_media: Inactive },
        Step::Reliable { fork: 0, described: true, early_media: None, on_prack: None },
        Step::Reliable { fork: 0, described: true, early_media: Some(SendRecv), on_prack: None },
        Step::CalleeUpdate { fork: 0, early_media: SendRecv },
        Step::Ends { fork: 0 },
        Step::Fails { rerouted: true },
        Step::Reliable { fork: 1, described: true, early_media: Some(Inactive), on_prack: None },
        Step::Reliable { fork: 0, described: false, early_media: Some(SendRecv), on_prack: None },
        Step::Reliable { fork: 0, described: true, early_media: Some(Inactive), on_prack: None },
        Step::Ends { fork: 1 },
        Step::Answers { fork: 2, sdp: Answer::Hold },
    ];
    let waived = replays(572, steps).await;
    assert!(waived > 0, "the returned dialog's waiver matches on seed 572");
}

#[tokio::test(start_paused = true)]
async fn seed_899_a_dialog_the_cap_dropped_returns_before_an_answer_on_hold() {
    let steps = vec![
        Step::Reliable { fork: 0, described: false, early_media: Some(Inactive), on_prack: None },
        Step::Reliable { fork: 2, described: false, early_media: Some(SendOnly), on_prack: None },
        Step::Crowd,
        Step::Unreliable { fork: 1, described: true, early_media: None, moves: false },
        Step::Unreliable { fork: 0, described: true, early_media: None, moves: false },
        Step::Unreliable { fork: 2, described: false, early_media: Some(SendOnly), moves: false },
        Step::Reliable { fork: 0, described: false, early_media: Some(Inactive), on_prack: None },
        Step::Ends { fork: 2 },
        Step::Unreliable { fork: 0, described: false, early_media: Some(Inactive), moves: false },
        Step::Answers { fork: 1, sdp: Answer::Hold },
    ];
    let waived = replays(899, steps).await;
    assert!(waived > 0, "the returned dialog's waiver matches on seed 899");
}

#[tokio::test(start_paused = true)]
async fn seed_897_a_fork_moves_twice_past_a_recvonly_one() {
    let steps = vec![
        Step::Unreliable { fork: 1, described: true, early_media: Some(SendRecv), moves: true },
        Step::Reliable { fork: 0, described: false, early_media: Some(Inactive), on_prack: None },
        Step::Reliable {
            fork: 0,
            described: true,
            early_media: Some(RecvOnly),
            on_prack: Some(Inactive),
        },
        Step::Reliable { fork: 2, described: false, early_media: Some(SendOnly), on_prack: None },
        Step::Reliable { fork: 2, described: true, early_media: None, on_prack: None },
        Step::CallerUpdate { fork: 0, early_media: Inactive },
        Step::Ends { fork: 2 },
        Step::Unreliable { fork: 1, described: false, early_media: Some(SendOnly), moves: false },
        Step::Unreliable { fork: 1, described: true, early_media: Some(RecvOnly), moves: true },
        Step::Answers { fork: 1, sdp: Answer::Own },
    ];
    replays(897, steps).await;
}

#[tokio::test(start_paused = true)]
async fn seed_898_a_fork_moves_in_force_after_a_199() {
    let steps = vec![
        Step::Reliable { fork: 1, described: false, early_media: Some(SendOnly), on_prack: None },
        Step::Unreliable { fork: 0, described: true, early_media: Some(RecvOnly), moves: false },
        Step::Reliable { fork: 2, described: false, early_media: None, on_prack: Some(Inactive) },
        Step::Unreliable { fork: 2, described: true, early_media: Some(SendOnly), moves: false },
        Step::Reliable { fork: 0, described: false, early_media: Some(SendOnly), on_prack: None },
        Step::Ends { fork: 1 },
        Step::Unreliable { fork: 2, described: true, early_media: Some(RecvOnly), moves: true },
        Step::Reliable { fork: 0, described: false, early_media: Some(Inactive), on_prack: None },
        Step::Unreliable { fork: 2, described: false, early_media: Some(SendOnly), moves: false },
        Step::Answers { fork: 0, sdp: Answer::Own },
    ];
    replays(898, steps).await;
}

#[tokio::test(start_paused = true)]
async fn seed_911_a_183_repeated_after_its_claim_was_withdrawn() {
    let steps = vec![
        Step::Reliable { fork: 1, described: false, early_media: Some(SendRecv), on_prack: None },
        Step::Unreliable { fork: 2, described: true, early_media: None, moves: false },
        Step::Unreliable { fork: 0, described: true, early_media: Some(SendRecv), moves: true },
        Step::Ends { fork: 1 },
        Step::Reliable { fork: 0, described: true, early_media: Some(SendOnly), on_prack: None },
        Step::Reliable {
            fork: 0,
            described: false,
            early_media: Some(RecvOnly),
            on_prack: Some(Inactive),
        },
        Step::Reliable { fork: 0, described: false, early_media: None, on_prack: None },
        Step::Ends { fork: 2 },
        Step::Unreliable { fork: 0, described: true, early_media: Some(SendRecv), moves: false },
        Step::Answers { fork: 0, sdp: Answer::Own },
    ];
    replays(911, steps).await;
}
