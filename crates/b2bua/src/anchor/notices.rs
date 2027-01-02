//! A relay's notices into the worker: the bounded inbox a host hands the
//! worker with its relay ([`MediaRelay::with_notices`]), and the sender the
//! host's listener delivers each notice through ([`NoticeSender`]). The
//! worker drains the inbox on a task of its own, supervised, and posts each
//! session gone to its calls as the command queue posts a far address
//! answered not held: one event, its source [`GoneSource::Notice`], through
//! the router's gate. The port is not involved: any relay's host can deliver.
//!
//! A notice is trusted as much as the host that delivers it: the host
//! delivers only a notice it has confirmed, one the relay it drives raised,
//! by its source and, where its transport does not prove that, by asking the
//! relay.
//!
//! The inbox's bound limits the hop from the host to the drain only. The
//! drain never waits: it posts each session on the worker's own re-entry
//! channel, as the command queue posts a command's answer, so the inbox
//! fills only while the drain does not run. A relay sends at most one notice
//! of a session gone for each session it held, and the host confirms each
//! before it delivers it, so the notices do not outnumber the sessions. A
//! full inbox drops the notice and counts it
//! ([`RelayCounts::notices_dropped`]): the call goes on until its next far
//! address is answered not held, or it ends by other means.
//!
//! [`MediaRelay::with_notices`]: super::MediaRelay::with_notices
//! [`RelayCounts::notices_dropped`]: super::RelayCounts::notices_dropped

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, Mutex};

use super::gone::GoneSource;
use super::queue::{supervised, CommandQueue};

/// Make an inbox of `bound` notices and the sender that fills it.
pub fn notice_channel(bound: NonZeroUsize) -> (NoticeSender, NoticeInbox) {
    #[expect(clippy::disallowed_methods, reason = "a NonZeroUsize bound is not zero")]
    let (tx, rx) = mpsc::channel(bound.get());
    let dropped = Arc::new(AtomicU64::new(0));
    let inbox = NoticeInbox { rx: Arc::new(Mutex::new(rx)), dropped: dropped.clone() };
    (NoticeSender { tx, dropped }, inbox)
}

/// Where a host delivers the relay's notices to one worker. Clones fill the
/// same inbox.
#[derive(Clone, Debug)]
pub struct NoticeSender {
    tx: mpsc::Sender<String>,
    dropped: Arc<AtomicU64>,
}

impl NoticeSender {
    /// Tell the worker that the relay let go the session named `session`
    /// with no release from the worker. Never waits. `Err` when the notice
    /// is dropped: the inbox full, counted, or its worker gone.
    pub fn gone(&self, session: impl Into<String>) -> Result<(), NoticeDropped> {
        match self.tx.try_send(session.into()) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                Err(NoticeDropped::Full)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(NoticeDropped::Closed),
        }
    }

    /// Tell the worker that the session named `session` is silent.
    pub fn silent(&self, _session: impl Into<String>) -> Result<(), NoticeDropped> {
        Ok(())
    }
}

/// Why a notice delivered did not enter the worker's inbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoticeDropped {
    /// The inbox holds its bound of notices: dropped, and counted in
    /// [`RelayCounts::notices_dropped`](super::RelayCounts::notices_dropped).
    #[error("the worker's notice inbox is full")]
    Full,
    /// The worker that read the inbox is gone: dropped, not counted.
    #[error("the worker that read the notice inbox is gone")]
    Closed,
}

/// The inbox of one worker's relay notices, read by that worker alone.
#[derive(Debug)]
pub struct NoticeInbox {
    rx: Arc<Mutex<mpsc::Receiver<String>>>,
    dropped: Arc<AtomicU64>,
}

impl NoticeInbox {
    /// The inbox's bound a host takes when it has no reason to state its
    /// own: 1 024 notices.
    pub const DEFAULT_BOUND: NonZeroUsize = match NonZeroUsize::new(1024) {
        Some(bound) => bound,
        None => NonZeroUsize::MIN,
    };

    /// The notices dropped because this inbox was full.
    pub(crate) fn dropped(&self) -> Arc<AtomicU64> {
        self.dropped.clone()
    }

    /// Drain the inbox until every sender is gone, each session posted to
    /// `queue`'s calls; a drain that panics is counted and started again:
    /// the notice it was posting is lost, the notices still in the inbox
    /// kept.
    pub(crate) async fn drain_into(self, queue: Arc<CommandQueue>) {
        let rx = self.rx;
        let posting = queue.clone();
        let body = move || drained(rx.clone(), posting.clone());
        supervised(body, move || queue.notice_reader_restarted()).await;
    }
}

/// Post each session in `rx` to `queue`'s calls, until every sender is gone.
async fn drained(rx: Arc<Mutex<mpsc::Receiver<String>>>, queue: Arc<CommandQueue>) {
    let mut rx = rx.lock().await;
    while let Some(session) = rx.recv().await {
        queue.post_gone(&session, GoneSource::Notice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("a bound above zero")
    }

    #[tokio::test]
    async fn a_full_inbox_drops_the_notice_and_counts_it() {
        let (sender, mut inbox) = notice_channel(bound(1));
        assert_eq!(sender.gone("w0|c@h|t#k1"), Ok(()));
        assert_eq!(sender.clone().gone("w0|c@h|t#k2"), Err(NoticeDropped::Full));
        assert_eq!(inbox.dropped().load(Ordering::Relaxed), 1);
        let rx = Arc::get_mut(&mut inbox.rx).expect("one reader").get_mut();
        assert_eq!(rx.recv().await.as_deref(), Some("w0|c@h|t#k1"));
    }

    #[test]
    fn a_notice_to_a_worker_gone_is_dropped_uncounted() {
        let (sender, inbox) = notice_channel(bound(4));
        let dropped = inbox.dropped();
        drop(inbox);
        assert_eq!(sender.gone("w0|c@h|t#k1"), Err(NoticeDropped::Closed));
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    /// Let every task the drain runs on go as far as it can: the paused
    /// current-thread runtime runs one task at a time, each to its next wait.
    async fn yields() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    /// The first post panics: the drain is counted restarted, the notice it
    /// was posting lost, the next one and one delivered after posted, and
    /// the drain ends once every sender is gone. The verdict depends on the
    /// paused current-thread runtime of the test, where [`yields`] lets the
    /// drain take every notice delivered before.
    #[tokio::test(start_paused = true)]
    async fn a_drain_that_panics_is_restarted_and_drains_the_rest() {
        let posted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = posted.clone();
        let first = std::sync::atomic::AtomicBool::new(true);
        let post: super::super::queue::GonePost = Box::new(move |event| {
            assert!(!first.swap(false, Ordering::SeqCst), "the first post panics");
            kept.lock().unwrap().push(event);
        });
        let port = Arc::new(crate::router::test_relay::Relay::default());
        let queue = CommandQueue::new(port, &super::super::RelayBounds::default(), post);
        let (sender, inbox) = notice_channel(bound(4));
        sender.gone("w0|a@h|t#k1").unwrap();
        sender.gone("w0|b@h|t#k2").unwrap();
        let drain = tokio::spawn(inbox.drain_into(queue.clone()));
        yields().await;
        assert_eq!(queue.counts().restarts, 1, "the panic counted");
        sender.gone("w0|c@h|t#k3").unwrap();
        yields().await;
        let posted = posted.lock().unwrap().clone();
        let names: Vec<String> = posted
            .iter()
            .filter_map(|event| super::super::gone::of(event).map(|g| g.session.to_string()))
            .collect();
        assert_eq!(names, ["w0|b@h|t#k2", "w0|c@h|t#k3"], "the panicked notice lost, the rest");
        drop(sender);
        yields().await;
        assert!(drain.is_finished(), "the drain ends once every sender is gone");
    }
}
