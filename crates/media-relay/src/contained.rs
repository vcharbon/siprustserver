//! The panic boundary of one session's step.

use std::future::{poll_fn, Future};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

/// The step unwound. What it was changing is not to be used again: its
/// caller ends the session the step was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Panicked;

/// What `step` answers, or that it panicked.
pub(crate) fn contained<T>(step: impl FnOnce() -> T) -> Result<T, Panicked> {
    catch_unwind(AssertUnwindSafe(step)).map_err(|_| Panicked)
}

/// What `step` resolves to, or that one of its polls panicked; it is not
/// polled after that.
pub(crate) async fn contained_task<F: Future>(step: F) -> Result<F::Output, Panicked> {
    let mut step = pin!(step);
    poll_fn(|cx| match contained(|| step.as_mut().poll(cx)) {
        Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(panicked) => Poll::Ready(Err(panicked)),
    })
    .await
}
