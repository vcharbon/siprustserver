//! When a process is told not to have run, and what it read then.

use super::*;

/// What was read before it ran again proves that it ran.
#[test]
fn what_is_read_as_a_process_runs_again_may_have_come_since_it_last_ran() {
    let watch = Lateness::default();
    for (due_ms, at_ms) in [(100, 104), (200, 260), (300, 305), (400, 900)] {
        watch.ran(due_ms, at_ms);
    }
    let stalls = watch.since(0);
    let read = [104, 199, 201, 259, 260, 262, 266, 305, 399, 899, 905, 906];
    let came = [104, 199, 201, 259, 200, 200, 266, 305, 399, 899, 400, 906];
    assert_eq!(read.map(|at_ms| stalls.arrived_ms(at_ms)), came);
    assert_eq!((stalls.worst_ms(), watch.since(261).worst_ms()), (500, 500));
    assert_eq!(watch.since(901), Stalls::default());
}

/// The process kept busy by another task for 80 ms.
#[tokio::test]
async fn a_process_that_does_not_run_is_noted() {
    let clock = Clock::system();
    let watch = Lateness::watched(clock);
    tokio::time::sleep(Duration::from_millis(20)).await;
    std::thread::sleep(Duration::from_millis(80));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!((60..500).contains(&watch.since(0).worst_ms()), "{watch:?}");
}
