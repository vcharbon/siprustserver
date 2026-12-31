//! The controls of a loop many calls share: it never waits out one slow poll
//! while a thread is free ([`run`], [`yield_now`]), it states whether it turns
//! ([`LoopPulse`]), it ends once it only panics ([`PanicRun`]), and a task of
//! it dies with its owner ([`AbortOnDrop`]).
//!
//! A task out of its cooperative budget, or that calls
//! `tokio::task::yield_now`, is woken from a list private to the thread that
//! polled it (tokio's `scheduler/defer.rs`), once every task ready there ran
//! and the thread looked at its sockets and timers: no other thread takes it
//! up, so it waits for as long as the next poll of that thread lasts. [`run`]
//! and [`yield_now`] wait there no longer than 1 ms: a timer
//! then wakes them on the thread that drives the timers, a free one while
//! there is one. A task that woke itself would be stolen at once, and would
//! hold off, for as long as its input lasts, what waits on that list and the
//! sockets and timers. The runtime has two threads or more, or no thread is
//! ever free.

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
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

mod abort_on_drop;
mod panic_run;
mod pulse;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use abort_on_drop::AbortOnDrop;
pub use panic_run::{Handled, PanicRun};
pub use pulse::LoopPulse;

/// How long a loop waits for its own thread before another takes it up.
const OWN_THREAD_WITHIN: Duration = Duration::from_millis(1);

/// `loop_`, taken up by any free thread each time it is out of its budget.
pub fn run<F: Future>(loop_: F) -> impl Future<Output = F::Output> {
    let mut loop_ = Box::pin(loop_);
    let mut elsewhere = None;
    poll_fn(move |cx| {
        drop(elsewhere.take());
        let polled = loop_.as_mut().poll(cx);
        if polled.is_pending() && !tokio::task::coop::has_budget_remaining() {
            let mut wake = Box::pin(woken_elsewhere());
            if wake.as_mut().poll(cx).is_pending() {
                elsewhere = Some(wake);
            } else {
                cx.waker().wake_by_ref();
            }
        }
        polled
    })
}

/// Let the other tasks run, as `tokio::task::yield_now` does, then be taken up
/// by any free thread, whatever budget is left. A `tokio::select!` it is
/// awaited in polls nothing once the task is out of its budget, so no timer is
/// armed there: the task then waits for its own thread, unless it runs under
/// [`run`].
pub async fn yield_now() {
    let mut own_thread = pin!(tokio::task::yield_now());
    let mut elsewhere = pin!(woken_elsewhere());
    poll_fn(|cx| {
        if own_thread.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        elsewhere.as_mut().poll(cx)
    })
    .await;
}

/// The timer that takes a loop off its thread, whatever budget is left.
fn woken_elsewhere() -> impl Future<Output = ()> {
    tokio::task::unconstrained(tokio::time::sleep(OWN_THREAD_WITHIN))
}

#[cfg(test)]
mod tests;
