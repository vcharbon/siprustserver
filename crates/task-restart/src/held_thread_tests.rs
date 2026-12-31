//! A supervised run beside a slow poll of its runtime, on real threads.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use shared_loop::testkit::on_one_of_two_threads;

use super::*;

static TABLE: Restarts<1> = Restarts::new(["turning"]);

/// The slow poll begins as the run is out of its budget: the free thread
/// takes the run up.
#[test]
fn a_run_goes_on_while_its_thread_is_held() {
    const TURNS: u32 = 1_000;
    let went_on = on_one_of_two_threads(|busy| async move {
        let turns = Arc::new(AtomicU32::new(0));
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        spawn_restarting(&TABLE, "turning", move || {
            let (busy, turns, tell) = (busy.clone(), turns.clone(), tell.clone());
            async move {
                let seen = turns.clone();
                let _ = tell.send(busy.slow_poll(move || seen.load(Ordering::SeqCst) == TURNS));
                for _ in 0..TURNS {
                    tokio::task::consume_budget().await;
                    turns.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        told.recv().await.expect("the run starts").await.expect("it ends")
    });
    assert!(went_on, "the run waited out the slow poll");
}
