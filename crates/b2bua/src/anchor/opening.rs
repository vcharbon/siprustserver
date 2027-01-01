//! A call's opening on the worker's relay: refused at once, before the relay
//! is asked, when the command queue is full or behind, or the breaker is
//! open, else awaited at most the opening's own bound within what the setup
//! budget has left. An opening not answered by then is refused all the same,
//! the relay asked, and is awaited on, off the call, for one retry bound or
//! until the queue abandons it. A grant landing then is released by name
//! through the queue, since the call it was for has been answered 503, and
//! after the call's own release, which the relay may have applied first. A
//! refusal landing then, and an opening given up at the retry bound, counted
//! and logged, may have made the session all the same: it is released again
//! where its release was handed over, else its call's own is still to come.
//! Each refusal is counted and logged once, by its reason
//! (`CommandQueue::refused`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::breaker::OpenBreaker;
use super::queue::{CommandQueue, LateOpen, OpeningRefused, Refusal};
use super::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Open, Release};
use crate::setup_budget::SetupBudget;

/// Why an opening the queue is too full for is refused.
pub(crate) const QUEUE_FULL: &str = "the relay's command queue is full";
/// Why an opening the queue is too far behind for is refused.
pub(crate) const QUEUE_BEHIND: &str = "the relay's command queue is behind";
/// Why an opening the breaker holds is refused.
pub(crate) const BREAKER_OPEN: &str = "the relay is not answering";
/// Why an opening its wait ran out on is refused.
pub(crate) const UNANSWERED: &str = "the relay did not answer the opening in time";
/// Why an opening the setup budget ran out on first is refused.
pub(crate) const BUDGET_SPENT: &str = "the setup budget ran out";

/// An opening's answer, awaited.
type Opening = Pin<Box<dyn Future<Output = Result<AnchorGrant, AnchorRefused>> + Send>>;

/// An opening refused: why, and whether the relay was asked for the session
/// first, so that it may hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenRefused {
    pub(crate) why: AnchorRefused,
    pub(crate) asked: bool,
}

impl OpenRefused {
    /// Refused for `why` before the relay was asked.
    pub(crate) fn unasked(why: &str) -> Self {
        Self { why: AnchorRefused(why.to_string()), asked: false }
    }

    /// Refused for `why` once the relay was asked.
    pub(crate) fn asked(why: AnchorRefused) -> Self {
        Self { why, asked: true }
    }
}

/// Open `open` on `port`, waiting at most `bound` within what `budget` has
/// left (see the module doc).
pub(crate) async fn open(
    port: &Arc<dyn AnchorPort>,
    queue: &Arc<CommandQueue>,
    breaker: &OpenBreaker,
    bound: Duration,
    open: Open,
    budget: SetupBudget,
) -> Result<AnchorGrant, OpenRefused> {
    if let Err(refusal) = queue.admit() {
        let why = match refusal {
            Refusal::Full => QUEUE_FULL,
            Refusal::Behind => QUEUE_BEHIND,
        };
        return Err(OpenRefused::unasked(why));
    }
    let Some(attempt) = breaker.attempt(Instant::now()) else {
        queue.refused(OpeningRefused::BreakerOpen);
        return Err(OpenRefused::unasked(BREAKER_OPEN));
    };
    let left = budget.remaining().unwrap_or(bound);
    let own_bound = bound <= left;
    let name = open.session.clone();
    let mut opening: Opening = Box::pin({
        let port = port.clone();
        async move { port.open(&open).await }
    });
    match tokio::time::timeout(bound.min(left), &mut opening).await {
        Ok(answer) => {
            attempt.answered();
            match answer {
                Ok(grant) => {
                    queue.granted();
                    Ok(grant)
                }
                Err(why) => {
                    queue.refused(OpeningRefused::ByRelay);
                    Err(OpenRefused::asked(why))
                }
            }
        }
        Err(_) => {
            let (why, reason) = if own_bound {
                attempt.missed(Instant::now());
                (UNANSWERED, OpeningRefused::Unanswered)
            } else {
                (BUDGET_SPENT, OpeningRefused::BudgetSpent)
            };
            queue.refused(reason);
            await_late(queue.late_open(&name), name, opening);
            Err(OpenRefused::asked(AnchorRefused(why.to_string())))
        }
    }
}

/// Await `opening`, missed, off the call for one retry bound, or until the
/// queue abandons it; the release of `name` its end owes is queued before the
/// opening stops counting as awaited.
pub(super) fn await_late<G: Send>(
    mut late: LateOpen,
    name: String,
    opening: impl Future<Output = Result<G, AnchorRefused>> + Send + Unpin + 'static,
) {
    observe::spawn_keeping_node(async move {
        let retry = late.queue().retry();
        let landed = tokio::select! {
            landed = tokio::time::timeout(retry, opening) => landed,
            () = late.abandoned() => return,
        };
        let is_granted = matches!(landed, Ok(Ok(_)));
        if landed.is_err() {
            late.given_up();
        }
        if is_granted || late.is_released() {
            late.queue().release_again(AnchorCommand::Release(Release::new(name)));
        }
    });
}

#[cfg(test)]
mod tests;
