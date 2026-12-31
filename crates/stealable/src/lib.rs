//! Loops that many calls share and that never wait out one slow poll while a
//! thread is free.
//!
//! A task out of its cooperative budget, or that calls
//! `tokio::task::yield_now`, is woken from a list private to the thread that
//! polled it (tokio's `scheduler/defer.rs`): no other thread takes it up, so it
//! waits for as long as that thread's next poll lasts. [`run`] and
//! [`yield_now`] have it taken up by another. The runtime has two threads or
//! more, or no thread is ever free.

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use std::future::{poll_fn, Future};
use std::time::Duration;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

/// `loop_`, taken up by any free thread each time it is out of its budget: it
/// wakes itself during its own poll, which puts it last on the thread's run
/// queue, which a free thread steals from.
pub fn run<F: Future>(loop_: F) -> impl Future<Output = F::Output> {
    let mut loop_ = Box::pin(loop_);
    poll_fn(move |cx| {
        let polled = loop_.as_mut().poll(cx);
        if polled.is_pending() && !tokio::task::coop::has_budget_remaining() {
            cx.waker().wake_by_ref();
        }
        polled
    })
}

/// How long a yield waits for its own thread before any other takes it up.
const OWN_THREAD_WITHIN: Duration = Duration::from_millis(1);

/// Let every task ready on this thread run, as `tokio::task::yield_now` does,
/// then go on: here, or past [`OWN_THREAD_WITHIN`] on the thread that drives
/// the timers, which is a free one while there is one.
pub async fn yield_now() {
    let elsewhere = tokio::task::unconstrained(tokio::time::sleep(OWN_THREAD_WITHIN));
    tokio::select! {
        biased;
        () = tokio::task::yield_now() => {}
        () = elsewhere => {}
    }
}

#[cfg(test)]
mod tests;
