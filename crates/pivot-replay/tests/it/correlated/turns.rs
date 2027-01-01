//! Two cells bearing one key take it in turn: the second waits until the first
//! released it, and longer where a late leg of the first may still come.

use super::{info_in_dialog_of, last_sent, run, run_scripted, Cell, Pace, System, WINDOW_MS};
use crate::fed_batch::spec_of;

/// The exit code of a run told to hang up.
const HUNG_UP: i64 = 5;

/// Two cells dialling one number hold one key: the second's call starts only
/// once the first's call settled and its window, opened at the start of its
/// settle, passed, its wait before its run, so neither fails and the
/// second's run lasts as the first's did.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn cells_dialling_one_number_take_their_turns_and_each_passes() {
    let cells = [Cell::of("alice-calls-bob", None), Cell::of("alice-calls-bob", None)];
    let ran = run(
        "correlated-in-turn",
        serde_json::json!({ "strategy": "to-user" }),
        &cells,
        Pace::AllAtOnce,
        System::DialsTheAddress,
    );

    assert_eq!(ran.exits(), [0, 0], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    let mut calls = ran.calls();
    calls.sort_unstable();
    let [(first_start, first_settled), (second_start, second_settled)] = calls[..] else {
        panic!("two calls: {calls:?}")
    };
    let first_ran = first_settled - first_start;
    let second_ran = second_settled - second_start;
    assert!(
        second_start >= first_settled
            && second_start >= first_start + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second call started at {second_start}, the first started at {first_start} and settled at {first_settled}"
    );
    assert!(
        second_ran < first_ran + i64::try_from(WINDOW_MS).expect("a window in ms"),
        "the second cell's run lasted {second_ran} ms, the first's {first_ran} ms: its wait was charged"
    );
}

/// A cell told to hang up in its window left nothing open: its key is held
/// back for the window alone, so the next cell dialling its number runs once
/// that passed, never 64·T1 later.
#[test]
fn a_cell_told_to_hang_up_in_its_window_holds_its_key_back_for_the_window_alone() {
    let cells = [Cell::of("alice-calls-bob", None), Cell::of("alice-calls-bob", None)];
    let ran = run(
        "correlated-window-ended",
        serde_json::json!({ "strategy": "to-user" }),
        &cells,
        Pace::OneHungUpAsItSettled,
        System::DialsTheAddress,
    );

    assert_eq!(ran.exits(), [HUNG_UP, HUNG_UP], "{:?}\n{}", ran.lines, ran.stderr);
    assert!(ran.every_call_passed(), "{}", ran.stderr);
    let [(_, first_settled), (second_start, _)] = ran.calls()[..] else {
        panic!("two calls: {:?}", ran.calls())
    };
    let held_back = second_start - first_settled;
    let window = i64::try_from(WINDOW_MS).expect("a window in ms");
    assert!(held_back >= window, "a late leg of the first call reaches the second: {held_back} ms");
    assert!(held_back < window + 2000, "the second call waited {held_back} ms");
}

/// Two cells dialling one party hold one key: the first to settle is sent a
/// new request in its window and fails, so its key cools; the second waits,
/// before its run, until the cooling passed, then passes, its run lasting
/// as the first's did: the wait is not charged to it.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_cell_held_back_on_a_key_cooling_after_a_failed_cell_runs_once_it_cooled_uncharged() {
    let mut failed: Option<String> = None;
    let (ran, _) = run_scripted(
        "correlated-cooling",
        serde_json::json!({ "strategy": "to-user" }),
        &[Cell::of("alice-calls-bob", None), Cell::of("alice-calls-bob", None)],
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, h| {
            if let (None, Some(spec)) = (&failed, spec_of(line, "settled")) {
                failed = Some(spec.to_string());
                let bye = last_sent(h, probe.called, "BYE", "bob").expect("the system's BYE");
                probe.send(&info_in_dialog_of(&bye, probe.addr()));
            }
        },
    );

    let first = usize::from(!failed.as_deref().is_some_and(|s| s.ends_with("cell0.spec.json")));
    let second = 1 - first;
    assert_eq!([ran.exit_of(first), ran.exit_of(second)], [1, 0], "{}", ran.stderr);
    let calls = ran.calls();
    let (first_ran, second_ran) =
        (calls[first].1 - calls[first].0, calls[second].1 - calls[second].0);
    let cooling = i64::try_from(sip_mux::RELEASE_HOLD.as_millis()).expect("ms");
    assert!(
        calls[second].0 >= calls[first].1 + cooling,
        "the second call started at {}, the first settled at {}",
        calls[second].0,
        calls[first].1
    );
    assert!(
        second_ran < first_ran + i64::try_from(WINDOW_MS).expect("ms"),
        "the second cell's run lasted {second_ran} ms, the first's {first_ran} ms: its wait was charged"
    );
}
