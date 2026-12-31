//! The router loop waits on no single call: every call's events pass through
//! it, so what it waits for on one call holds the others. Each wait a call's
//! turn may make for the call's sake is noted here as it is entered: one
//! entered on the loop's own task is kept in the process's record of
//! violations ([`crate::model_invariants::violations`]), which fails the run
//! of a harness. The turn goes on.
//!
//! The mark is the task's: a turn or a deferred step the loop spawned waits
//! freely. A build without debug assertions notes nothing.

use std::future::Future;

/// The call's own lock.
pub(crate) const CALL_LOCK: &str = "the call's lock";
/// The thaw fence that holds the call.
pub(crate) const THAW_FENCE: &str = "the thaw fence";
/// The call's outbox, until it has nothing queued.
pub(crate) const OUTBOX_DRAIN: &str = "the outbox drain";
/// The entry of the call's outbox being sent.
pub(crate) const OUTBOX_SENDING: &str = "the outbox's sending lock";
/// The limiter's answer to an admit.
pub(crate) const LIMITER_ADMIT: &str = "a limiter admit";
/// The decision engine's answer.
pub(crate) const DECISION: &str = "a decision request";

#[cfg(debug_assertions)]
tokio::task_local! {
    static ON_THE_LOOP: ();
}

/// `run`, the router loop, its waits on one call noted.
#[cfg(debug_assertions)]
pub(crate) fn watched<F: Future>(run: F) -> impl Future<Output = F::Output> {
    ON_THE_LOOP.scope((), run)
}

/// `run`, the router loop.
#[cfg(not(debug_assertions))]
pub(crate) fn watched<F: Future>(run: F) -> impl Future<Output = F::Output> {
    run
}

/// Note a wait for `what`, on behalf of `of`: the call it is for, or the
/// request that is made.
#[cfg(debug_assertions)]
pub(crate) fn entered(what: &'static str, of: &str) {
    if ON_THE_LOOP.try_with(|()| ()).is_ok() {
        crate::model_invariants::loop_waits(what, of);
    }
}

/// Notes nothing.
#[cfg(not(debug_assertions))]
pub(crate) fn entered(_what: &'static str, _of: &str) {}

#[cfg(test)]
mod tests;
