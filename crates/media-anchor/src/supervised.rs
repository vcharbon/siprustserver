//! A relay of this process, started again when it ends ([`SupervisedRelay`]): a
//! media owner or the control task of one that fails ends it whole (ADR-0093),
//! its sessions told gone, and the workers it serves go on with the next.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use media_relay::{RelayHandle, RelayNotice};
use shared_loop::AbortOnDrop;
use task_restart::RESTART_DELAY;
use tokio::sync::mpsc::Receiver;
use tokio::sync::watch;

use crate::forward::NoticeForwarder;
use crate::RelayAnchor;

/// The relay that runs now, if one does.
pub(crate) type Running = watch::Receiver<Option<RelayHandle>>;

/// A relay started, and the channel its notices come out of.
pub type Started = (RelayHandle, Receiver<RelayNotice>);

/// A relay that runs as long as this is held: one that ends is started again
/// [`RESTART_DELAY`] after its last notice is forwarded. Until then every port on
/// it refuses an opening, as on a relay closed, and answers what it is told of a
/// session as not held: the next holds no session of the one before.
pub struct SupervisedRelay {
    running: Running,
    forwarder: NoticeForwarder,
    restarts: Arc<AtomicU64>,
    _supervision: AbortOnDrop,
}

impl SupervisedRelay {
    /// The relay `start` starts, now and each time, on the runtime this is
    /// called on.
    pub fn spawn(mut start: impl FnMut() -> Started + Send + 'static) -> Self {
        let (handle, mut notices) = start();
        let (runs, running) = watch::channel(Some(handle));
        let (forwarder, restarts) = (NoticeForwarder::default(), Arc::new(AtomicU64::new(0)));
        let (forwarding, restarted) = (forwarder.clone(), restarts.clone());
        let supervision = tokio::spawn(shared_loop::run(async move {
            loop {
                forwarding.drain(notices).await;
                runs.send_replace(None);
                tracing::error!("the media relay ended; it is started again");
                let (handle, next) = loop {
                    tokio::time::sleep(RESTART_DELAY).await;
                    if let Ok(started) = catch_unwind(AssertUnwindSafe(&mut start)) {
                        break started;
                    }
                };
                restarted.fetch_add(1, Ordering::Relaxed);
                runs.send_replace(Some(handle));
                notices = next;
            }
        }));
        Self { running, forwarder, restarts, _supervision: AbortOnDrop(supervision) }
    }

    /// A port on the relay, the relay pair named `pair`, whichever run of it
    /// serves ([`RelayAnchor::new`]).
    pub fn anchor(&self, pair: impl Into<Arc<str>>) -> RelayAnchor {
        RelayAnchor { supervised: true, ..RelayAnchor::on(self.running.clone(), pair) }
    }

    /// Where the notices of each run of the relay go. An inbox of as many as the
    /// relay has pairs takes that of every session it holds as it ends.
    pub fn forwarder(&self) -> &NoticeForwarder {
        &self.forwarder
    }

    /// The run that serves, as it changes.
    pub(crate) fn runs(&self) -> Running {
        self.running.clone()
    }

    /// The relay that runs; `None` between two.
    pub fn running(&self) -> Option<RelayHandle> {
        self.running.borrow().clone()
    }

    /// How often it was started again.
    pub fn restarts(&self) -> u64 {
        self.restarts.load(Ordering::Relaxed)
    }
}
