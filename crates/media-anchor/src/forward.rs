//! The relay's notices, forwarded in-process to the workers it serves
//! ([`NoticeForwarder`]). A notice of a session gone goes to the worker whose
//! notice address it carries, the address last stated with one of the
//! session's far addresses: one relay serves several workers, each named by
//! its address. The relay is in the same process, so a notice is the relay's
//! own and needs no confirmation. An inactivity notice is not forwarded: a
//! call ends on proof that its session is gone, never on silence.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use b2bua::anchor::{notice_channel, NoticeDropped, NoticeInbox, NoticeSender};
use media_relay::RelayNotice;
use media_relay_core::Notice;
use tokio::sync::mpsc::UnboundedReceiver;

/// Forwards a relay's notices of sessions gone to the workers routed by
/// their notice address. Clones share the routes and the count.
#[derive(Clone, Debug, Default)]
pub struct NoticeForwarder {
    routes: Arc<Routes>,
}

#[derive(Debug, Default)]
struct Routes {
    to: Mutex<BTreeMap<Arc<str>, NoticeSender>>,
    unrouted: AtomicU64,
}

impl NoticeForwarder {
    /// Forward each notice `notices` hands out, on a task of its own, which
    /// ends once the relay is closed.
    pub fn spawn(mut notices: UnboundedReceiver<RelayNotice>) -> Self {
        let forwarder = Self::default();
        let forwarding = forwarder.clone();
        tokio::spawn(async move {
            while let Some(notice) = notices.recv().await {
                forwarding.forward(notice);
            }
        });
        forwarder
    }

    /// The notices addressed to `to` go to `sender` from now on, in place of
    /// those of any worker routed under `to` before.
    pub fn route(&self, to: &str, sender: NoticeSender) {
        self.routes().insert(Arc::from(to), sender);
    }

    /// A new inbox of `bound` notices for the worker whose notice address is
    /// `to`, routed here ([`route`](Self::route)).
    pub fn inbox_for(&self, to: &str, bound: NonZeroUsize) -> NoticeInbox {
        let (sender, inbox) = notice_channel(bound);
        self.route(to, sender);
        inbox
    }

    /// The notices of a session gone that reached no worker's inbox: with
    /// no session name or no notice address, addressed to no worker routed
    /// here, or to a worker gone. One its worker's inbox had no room for is
    /// counted by that worker.
    pub fn unrouted(&self) -> u64 {
        self.routes.unrouted.load(Ordering::Relaxed)
    }

    fn forward(&self, notice: RelayNotice) {
        let RelayNotice { notice: Notice::Gone { .. }, name, to } = notice else { return };
        let delivered = match (name, to) {
            (Some(name), Some(to)) => {
                self.routes().get(&to).map(|sender| sender.gone(name.as_ref()))
            }
            _ => None,
        };
        if !matches!(delivered, Some(Ok(()) | Err(NoticeDropped::Full))) {
            self.routes.unrouted.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The routes, taken as they stand after a panic elsewhere: each entry
    /// is written whole.
    fn routes(&self) -> MutexGuard<'_, BTreeMap<Arc<str>, NoticeSender>> {
        self.routes.to.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
