//! The workers a process has, and its exit beside a thread held in one poll.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

use super::*;

#[test]
fn a_process_has_a_worker_beside_the_one_a_turn_holds() {
    assert_eq!(workers(None, 1), Ok(2), "a process of one core");
    assert_eq!(workers(None, 16), Ok(16));
    assert_eq!(workers(Some("4"), 16), Ok(4));
    for refused in ["1", "0", "", "many"] {
        let error = workers(Some(refused), 16).expect_err("refused");
        assert!(error.contains("TOKIO_WORKER_THREADS"), "{error}");
    }
}

/// A task that holds its thread in one poll cannot hold the exit: the
/// exit code comes back within the bound. Real threads and a real clock:
/// the wedge is a thread that never returns to the runtime.
#[test]
fn a_thread_held_in_one_poll_does_not_hold_the_exit() {
    let release = Arc::new(AtomicBool::new(false));
    let held = release.clone();
    let (exited, exit) = mpsc::channel();
    let process = std::thread::spawn(move || {
        let serve = async move {
            let (started, start) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let _ = started.send(());
                while !held.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            let _ = start.await;
            ExitCode::FAILURE
        };
        let code = block_on_within("test", serve, Duration::from_millis(20));
        let _ = exited.send(code);
    });
    let code = exit.recv_timeout(Duration::from_millis(500));
    release.store(true, Ordering::Relaxed);
    assert_eq!(code, Ok(ExitCode::FAILURE), "the exit came back with the thread still held");
    process.join().expect("the process thread ends");
}
