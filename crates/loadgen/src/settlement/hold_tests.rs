use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

use super::{After, Fold, Tail, Write};
use crate::class::CallOutcome;

/// The steps a [`Tail`] ran, in order.
type Ran = Arc<Mutex<Vec<&'static str>>>;

fn step(ran: &Ran, name: &'static str) -> After {
    let ran = ran.clone();
    Box::new(move || ran.lock().unwrap().push(name))
}

/// Hand `tail` the three steps, awaited or not; what ran by then. The write
/// settles the call `degraded`, which the fold reads.
fn finish(tail: Tail, ran: &Ran, awaited: bool) -> Vec<&'static str> {
    let (w, f) = (ran.clone(), ran.clone());
    let write: Write = Box::new(move || {
        w.lock().unwrap().push("write");
        CallOutcome::Degraded { branch: "answered", failed: vec!["caller.INFO.500".into()] }
    });
    let fold: Fold = Box::new(move |outcome| {
        assert!(
            matches!(outcome, CallOutcome::Degraded { .. }),
            "the fold reads the write's outcome"
        );
        f.lock().unwrap().push("fold");
    });
    tail.finish(write, fold, step(ran, "last"), awaited);
    ran.lock().unwrap().clone()
}

/// A call not held writes, folds and runs its last step at once, in that
/// order, whether or not it awaited a final.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_not_held_runs_its_last_step_after_fold_and_write() {
    for awaited in [true, false] {
        let ran = Ran::default();
        assert_eq!(finish(Tail(None), &ran, awaited), ["write", "fold", "last"], "{awaited}");
    }
}

/// A held call that awaited a final runs every step after its release; one
/// that awaited none writes now, and folds then runs its last step after
/// the release.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_held_call_runs_its_last_step_after_its_release() {
    let cases: [(bool, &[&str], [&str; 3]); 2] =
        [(true, &[], ["write", "fold", "last"]), (false, &["write"], ["write", "fold", "last"])];
    for (awaited, before, after) in cases {
        let ran = Ran::default();
        let (tx, rx) = oneshot::channel::<After>();
        assert_eq!(finish(Tail(Some(tx)), &ran, awaited), before, "before the release: {awaited}");
        rx.blocking_recv().unwrap()();
        assert_eq!(*ran.lock().unwrap(), after, "after the release: {awaited}");
    }
}
