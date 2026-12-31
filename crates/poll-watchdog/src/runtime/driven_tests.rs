//! The driver of the runtime's sockets and timers beside a turn that holds the
//! thread it ran on.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::block_on;

/// A turn woken by the runtime's driver alone, as an answer or a timer
/// wakes one, holds the thread that drove it: the timers of the others
/// fire meanwhile. Real threads and a real clock.
#[test]
fn a_turn_holding_the_thread_that_drove_it_holds_no_timer_of_the_others() {
    let serve = async {
        let fired = Arc::new(AtomicBool::new(false));
        let other = fired.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            other.store(true, Ordering::SeqCst);
        });
        let turn = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let since = std::time::Instant::now();
            while !fired.load(Ordering::SeqCst) && since.elapsed() < Duration::from_millis(800) {
                std::thread::sleep(Duration::from_millis(1));
            }
            fired.load(Ordering::SeqCst)
        });
        if turn.await.expect("the turn ends") {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    };
    assert_eq!(block_on("test", serve), ExitCode::SUCCESS, "the timer waited out the turn");
}
