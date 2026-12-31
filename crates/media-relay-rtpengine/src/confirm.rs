//! The confirmation of each callback heard: a bounded queue of the session
//! names the listener took, and the task that asks the relay of each, one
//! `query` at a time, off the listener's answer. Only a session the relay
//! answers it holds no more (`Unknown call-id`) is delivered to the
//! worker's notice inbox: a callback forged, or stale while the relay holds
//! a session of that name again, ends no call.
//!
//! The task is supervised (ADR-0051 §5): the queue lives in shared state,
//! so a run that panics is counted under [`CONFIRMER`] and made again, the
//! name it was confirming lost, the names still queued kept.

use std::num::NonZeroUsize;
use std::sync::Arc;

use b2bua::anchor::NoticeSender;
use shared_loop::AbortOnDrop;
use tokio::sync::{mpsc, Mutex};

use crate::notice_counters::NoticeCounts;
use crate::port::{Queried, RtpenginePort};
use crate::supervise::{CONFIRMER, RESTARTS};

/// The queue's sending end, held by the listener.
pub(crate) type Queue = mpsc::Sender<String>;

/// The queue the listener fills, bounded at `max` names, at least one, and
/// the task that confirms each through `port`, delivering each one
/// confirmed through `notices`, every outcome counted in `counts`; spawned
/// on the runtime this is called on. The task ends once the queue's
/// sending end is gone and the names in it are confirmed, or its guard is.
pub(crate) fn start(
    max: usize,
    port: Arc<RtpenginePort>,
    notices: NoticeSender,
    counts: Arc<NoticeCounts>,
) -> (Queue, AbortOnDrop) {
    let bound = NonZeroUsize::new(max).unwrap_or(NonZeroUsize::MIN);
    #[expect(clippy::disallowed_methods, reason = "a NonZeroUsize bound is not zero")]
    let (queue, names) = mpsc::channel(bound.get());
    let names = Arc::new(Mutex::new(names));
    let task = task_restart::spawn_restarting(&RESTARTS, CONFIRMER, move || {
        confirm(names.clone(), port.clone(), notices.clone(), counts.clone())
    });
    (queue, AbortOnDrop(task))
}

/// Each name of `names` asked of the relay through `port`, in order, until
/// the queue's sending end is gone.
async fn confirm(
    names: Arc<Mutex<mpsc::Receiver<String>>>,
    port: Arc<RtpenginePort>,
    notices: NoticeSender,
    counts: Arc<NoticeCounts>,
) {
    let mut names = names.lock().await;
    while let Some(name) = names.recv().await {
        let counter = match port.query(&name).await {
            Ok(Queried::Gone) => match notices.gone(name) {
                Ok(()) => &counts.confirmed,
                Err(_) => &counts.undelivered,
            },
            Ok(Queried::Held(_)) => &counts.held,
            Ok(Queried::Refused(_)) | Err(_) => &counts.unanswered,
        };
        NoticeCounts::bump(counter);
    }
}
