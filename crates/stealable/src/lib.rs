//! Loops that many calls share and that never wait out one slow poll while a
//! thread is free.
//!
//! A task out of its cooperative budget, or that calls
//! `tokio::task::yield_now`, is woken from a list private to the thread that
//! polled it (tokio's `scheduler/defer.rs`): no other thread takes it up, so it
//! waits for as long as that thread's next poll lasts. A task that wakes
//! itself during its own poll goes to that thread's run queue instead, which a
//! free thread steals from. [`run`] and [`yield_now`] wake that way. The
//! runtime has two threads or more, or no thread is ever free.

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
use std::task::Poll;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

/// `loop_`, taken up by any free thread each time it is out of its budget.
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

/// Let the other tasks run, then be taken up by any free thread.
pub async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests;
