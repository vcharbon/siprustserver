use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

use super::{After, Tail};

/// The steps a [`Tail`] ran, in order.
type Ran = Arc<Mutex<Vec<&'static str>>>;

fn step(ran: &Ran, name: &'static str) -> After {
    let ran = ran.clone();
    Box::new(move || ran.lock().unwrap().push(name))
}

/// Hand `tail` the three steps, awaited or not; what ran by then.
fn finish(tail: Tail, ran: &Ran, awaited: bool) -> Vec<&'static str> {
    tail.finish(step(ran, "fold"), step(ran, "write"), step(ran, "last"), awaited);
    ran.lock().unwrap().clone()
}

/// A call not held runs its fold, its write and its last step at once, the
/// last step after both, whether or not it awaited a final.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_not_held_runs_its_last_step_after_fold_and_write() {
    let cases = [(true, ["fold", "write", "last"]), (false, ["write", "fold", "last"])];
    for (awaited, order) in cases {
        let ran = Ran::default();
        assert_eq!(finish(Tail(None), &ran, awaited), order, "{awaited}");
    }
}

/// A held call that awaited a final runs every step after its release; one
/// that awaited none writes now, and folds then runs its last step after
/// the release.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_held_call_runs_its_last_step_after_its_release() {
    let cases: [(bool, &[&str], [&str; 3]); 2] =
        [(true, &[], ["fold", "write", "last"]), (false, &["write"], ["write", "fold", "last"])];
    for (awaited, before, after) in cases {
        let ran = Ran::default();
        let (tx, rx) = oneshot::channel::<After>();
        assert_eq!(finish(Tail(Some(tx)), &ran, awaited), before, "before the release: {awaited}");
        rx.blocking_recv().unwrap()();
        assert_eq!(*ran.lock().unwrap(), after, "after the release: {awaited}");
    }
}
