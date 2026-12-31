//! A loop past its budget, or that yields, goes on while the thread it ran on
//! is held by the next poll.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::testkit::{on_one_of_two_threads, Busy};

/// More turns than one budget holds.
const TURNS: usize = 1_000;

/// Whether a loop of [`TURNS`], each ending as `$each`, runs to its end during
/// the slow poll it queued on its first turn.
macro_rules! goes_on_behind_a_slow_poll {
    ($run:path, $each:expr) => {
        on_one_of_two_threads(|busy: Busy| async move {
            let turns = Arc::new(AtomicUsize::new(0));
            let turned = turns.clone();
            let (tell, told) = tokio::sync::oneshot::channel();
            tokio::spawn($run(async move {
                let seen = turned.clone();
                let slow = busy.slow_poll(move || seen.load(Ordering::SeqCst) == TURNS);
                let _ = tell.send(slow);
                for _ in 0..TURNS {
                    $each.await;
                    turned.fetch_add(1, Ordering::SeqCst);
                }
            }));
            told.await.expect("the slow poll is queued").await.expect("it ends")
        })
    };
}

#[test]
fn a_loop_out_of_its_budget_goes_on_while_its_thread_is_held() {
    assert!(goes_on_behind_a_slow_poll!(super::run, tokio::task::consume_budget()));
}

#[test]
fn a_loop_that_yields_goes_on_while_its_thread_is_held() {
    assert!(goes_on_behind_a_slow_poll!(std::convert::identity, super::yield_now()));
}

/// The task spends what is left of its budget.
async fn spend() {
    while tokio::task::coop::has_budget_remaining() {
        tokio::task::consume_budget().await;
    }
}

#[test]
fn a_loop_that_yields_out_of_its_budget_goes_on_while_its_thread_is_held() {
    assert!(goes_on_behind_a_slow_poll!(std::convert::identity, async {
        spend().await;
        super::yield_now().await;
    }));
}
