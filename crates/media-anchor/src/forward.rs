//! The relay's notices, forwarded in-process to the workers it serves
//! ([`NoticeForwarder`]). A notice of a session gone goes to the worker whose
//! notice address it carries, the address last stated with one of the
//! session's far addresses: one relay serves several workers, each named by
//! its address. The relay is in the same process, so a notice is the relay's
//! own and needs no confirmation. An inactivity notice goes only to a worker
//! whose host asks for it ([`NoticeForwarder::route_hearing_silences`]), which
//! releases the session where no call owns it: a call ends on proof that its
//! session is gone, never on silence.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use b2bua::anchor::{notice_channel, NoticeDropped, NoticeInbox, NoticeSender};
use lock_poison::Recoveries;
use media_relay::RelayNotice;
use media_relay_core::Notice;
use tokio::sync::mpsc::Receiver;

/// Forwards a relay's notices to the workers routed by their notice address.
/// Clones share the routes and the count.
#[derive(Clone, Debug, Default)]
pub struct NoticeForwarder {
    routes: Arc<Routes>,
}

#[derive(Debug, Default)]
struct Routes {
    to: Mutex<BTreeMap<Arc<str>, Route>>,
    forwarded: AtomicU64,
    unrouted: AtomicU64,
}

#[derive(Debug)]
struct Route {
    sender: NoticeSender,
    hears_silences: bool,
}

impl NoticeForwarder {
    /// Forward each notice `notices` hands out, on a task of its own, which
    /// ends once the relay is closed.
    pub fn spawn(notices: Receiver<RelayNotice>) -> Self {
        let forwarder = Self::default();
        let forwarding = forwarder.clone();
        tokio::spawn(shared_loop::run(async move { forwarding.drain(notices).await }));
        forwarder
    }

    /// Forward each notice `notices` hands out, until the relay is closed.
    pub(crate) async fn drain(&self, mut notices: Receiver<RelayNotice>) {
        while let Some(notice) = notices.recv().await {
            self.forward(notice);
        }
    }

    /// The notices of a session gone addressed to `to` go to `sender` from now
    /// on, in place of any worker routed under `to` before.
    pub fn route(&self, to: &str, sender: NoticeSender) {
        self.routes().insert(Arc::from(to), Route { sender, hears_silences: false });
    }

    /// [`route`](Self::route), the inactivity notices addressed to `to` among
    /// them.
    pub fn route_hearing_silences(&self, to: &str, sender: NoticeSender) {
        self.routes().insert(Arc::from(to), Route { sender, hears_silences: true });
    }

    /// A new inbox of `bound` notices for the worker whose notice address is
    /// `to`, routed here ([`route`](Self::route)).
    pub fn inbox_for(&self, to: &str, bound: NonZeroUsize) -> NoticeInbox {
        let (sender, inbox) = notice_channel(bound);
        self.route(to, sender);
        inbox
    }

    /// The notices of a session gone handed to the inbox of the worker they
    /// name; one the inbox had no room for among them, which that worker
    /// counts dropped.
    pub fn forwarded(&self) -> u64 {
        self.routes.forwarded.load(Ordering::Relaxed)
    }

    /// The notices of a session gone that reached no worker's inbox: with
    /// no session name or no notice address, addressed to no worker routed
    /// here, or to a worker gone. One its worker's inbox had no room for is
    /// counted by that worker.
    pub fn unrouted(&self) -> u64 {
        self.routes.unrouted.load(Ordering::Relaxed)
    }

    fn forward(&self, notice: RelayNotice) {
        let RelayNotice { notice, name, to } = notice;
        match notice {
            Notice::Gone { .. } => self.forward_gone(name, to),
            Notice::Inactive { .. } => self.forward_silent(name, to),
        }
    }

    fn forward_silent(&self, name: Option<Arc<str>>, to: Option<Arc<str>>) {
        let (Some(name), Some(to)) = (name, to) else { return };
        if let Some(route) = self.routes().get(&to).filter(|route| route.hears_silences) {
            let _ = route.sender.silent(name.as_ref());
        }
    }

    fn forward_gone(&self, name: Option<Arc<str>>, to: Option<Arc<str>>) {
        let delivered = match (name, to) {
            (Some(name), Some(to)) => {
                self.routes().get(&to).map(|route| route.sender.gone(name.as_ref()))
            }
            _ => None,
        };
        let count = match delivered {
            Some(Ok(()) | Err(NoticeDropped::Full)) => &self.routes.forwarded,
            _ => &self.routes.unrouted,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    /// The routes, taken as they stand after a panic elsewhere: each entry
    /// is written whole.
    fn routes(&self) -> MutexGuard<'_, BTreeMap<Arc<str>, Route>> {
        RECOVERIES.mutex(&self.routes.to, NOTICE_ROUTES)
    }
}

/// The name of the forwarder's lock on its routes (ADR-0051 §7).
const NOTICE_ROUTES: &str = "notice_routes";

/// The recoveries of the forwarders' locks in this process.
static RECOVERIES: Recoveries<1> = Recoveries::new([NOTICE_ROUTES]);

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use media_relay_core::SessionId;
    use tokio::sync::mpsc;

    use super::*;

    const SESSION: SessionId = SessionId(7);

    fn gone(name: Option<&str>, to: Option<&str>) -> RelayNotice {
        let (name, to) = (name.map(Arc::from), to.map(Arc::from));
        RelayNotice { notice: Notice::Gone { session: SESSION }, name, to }
    }

    fn inactive(to: &str) -> RelayNotice {
        let notice = Notice::Inactive { session: SESSION, idle_since: Duration::ZERO };
        RelayNotice { notice, name: Some(Arc::from("w0|c@h|t#k1")), to: Some(Arc::from(to)) }
    }

    /// What a forwarder made of `notices`: its one route, at `node`, an
    /// inbox of one notice, kept unread; that route's sender and inbox, and
    /// the forwarder. The verdict depends on the current-thread runtime of
    /// `#[tokio::test]`: one yield lets the forwarder's task handle every
    /// notice sent before it.
    async fn forwarded(notices: Vec<RelayNotice>) -> (NoticeSender, NoticeInbox, NoticeForwarder) {
        let (tx, rx) = mpsc::channel(notices.len());
        let forwarder = NoticeForwarder::spawn(rx);
        let (sender, inbox) = notice_channel(NonZeroUsize::MIN);
        forwarder.route("node", sender.clone());
        for notice in notices {
            tx.try_send(notice).expect("the forwarder reads");
        }
        drop(tx);
        tokio::task::yield_now().await;
        (sender, inbox, forwarder)
    }

    #[tokio::test]
    async fn a_notice_of_a_session_gone_fills_the_inbox_of_the_node_it_names() {
        let notices = vec![gone(Some("w0|c@h|t#k1"), Some("node"))];
        let (sender, _inbox, forwarder) = forwarded(notices).await;
        assert_eq!(sender.gone("w0|c@h|t#k2"), Err(NoticeDropped::Full), "the inbox took it");
        assert_eq!((forwarder.forwarded(), forwarder.unrouted()), (1, 0));
    }

    #[tokio::test]
    async fn an_inactivity_notice_goes_to_no_node_and_is_not_counted() {
        let (sender, _inbox, forwarder) = forwarded(vec![inactive("node")]).await;
        assert_eq!(sender.gone("w0|c@h|t#k2"), Ok(()), "the inbox was empty");
        assert_eq!((forwarder.forwarded(), forwarder.unrouted()), (0, 0));
    }

    #[tokio::test]
    async fn a_notice_with_no_name_no_address_or_an_address_no_node_has_is_counted() {
        let notices = vec![
            gone(None, Some("node")),
            gone(Some("w0|c@h|t#k1"), None),
            gone(Some("w0|c@h|t#k1"), Some("elsewhere")),
        ];
        let (sender, _inbox, forwarder) = forwarded(notices).await;
        assert_eq!(sender.gone("w0|c@h|t#k2"), Ok(()), "the inbox was empty");
        assert_eq!((forwarder.forwarded(), forwarder.unrouted()), (0, 3));
    }

    /// The verdict depends on the current-thread runtime of `#[tokio::test]`:
    /// one yield lets the forwarder's task handle the notice sent before it.
    #[tokio::test]
    async fn a_notice_to_a_node_whose_inbox_is_gone_is_counted() {
        let notices = vec![gone(Some("w0|c@h|t#k1"), Some("node"))];
        let (tx, rx) = mpsc::channel(notices.len());
        let forwarder = NoticeForwarder::spawn(rx);
        let (sender, inbox) = notice_channel(NonZeroUsize::MIN);
        forwarder.route("node", sender);
        drop(inbox);
        for notice in notices {
            tx.try_send(notice).expect("the forwarder reads");
        }
        tokio::task::yield_now().await;
        assert_eq!((forwarder.forwarded(), forwarder.unrouted()), (0, 1));
    }
}
