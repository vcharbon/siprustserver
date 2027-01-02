//! [`ConnectNow`] — a request that a puller connect at once, and how that
//! connect went. A dead verdict that meets the Backup flow's stream down or
//! reconnecting asks for one (ADR-0047 D1): it skips the backoff, and a
//! connect in flight when it arrives starts afresh, so the connect that
//! answers starts at or after the request, bounded by the connect bound.
//!
//! [`ConnectNow::want`] asks for less: a connect begun from an instant on,
//! however many want one, and none in flight is started afresh for it.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// How the connect a [`ConnectNow`] request asked for went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The peer took the connection: the stream is open.
    Connected,
    /// The connect was refused or ran out its bound.
    Failed,
    /// No lookup found the peer's address within the connect bound, and none
    /// was kept from an earlier one: nothing was tried, so nothing is read of
    /// the peer.
    Unresolved,
}

/// Asks a running puller for one connect at once. Cheap to clone.
#[derive(Clone, Debug)]
pub struct ConnectNow {
    now: mpsc::UnboundedSender<oneshot::Sender<Attempt>>,
    wanted: Arc<watch::Sender<Option<Instant>>>,
}

/// Where a puller reads the requests a [`ConnectNow`] sends.
pub(super) struct AskRx {
    now: mpsc::UnboundedReceiver<oneshot::Sender<Attempt>>,
    wanted: watch::Receiver<Option<Instant>>,
}

impl ConnectNow {
    /// Ask for one connect now. The receiver resolves to how it went, or to an
    /// error when the puller ended first, cancelled or replaced. Dropping the
    /// receiver withdraws the request.
    pub fn ask(&self) -> oneshot::Receiver<Attempt> {
        let (reply, answer) = oneshot::channel();
        let _ = self.now.send(reply);
        answer
    }

    /// Want a connect begun at `since` or after: one that already began then
    /// is it, else the next one, made as soon as the one in flight ended and
    /// the pace of [`Asks::due`] allows. Its end is read on
    /// [`PullerStatus`](super::PullerStatus).
    pub fn want(&self, since: Instant) {
        self.wanted.send_if_modified(|wanted| {
            let later = *wanted < Some(since);
            if later {
                *wanted = Some(since);
            }
            later
        });
    }
}

/// The puller's side: the requests not answered yet.
#[derive(Default)]
pub(super) struct Asks {
    rx: Option<mpsc::UnboundedReceiver<oneshot::Sender<Attempt>>>,
    waiting: Vec<oneshot::Sender<Attempt>>,
    wanted: Option<watch::Receiver<Option<Instant>>>,
    /// When the last connect began.
    begun: Option<Instant>,
    /// The last connect was one wanted since the one before it began.
    was_wanted: bool,
    /// The last connect failed with a request waiting on it.
    failed: bool,
}

impl Asks {
    /// A request channel: the sender for the supervisor, the receiver for the
    /// puller.
    pub(super) fn channel() -> (ConnectNow, AskRx) {
        let (now, now_rx) = mpsc::unbounded_channel();
        let (wanted, wanted_rx) = watch::channel(None);
        (ConnectNow { now, wanted: Arc::new(wanted) }, AskRx { now: now_rx, wanted: wanted_rx })
    }

    pub(super) fn new(rx: Option<AskRx>) -> Self {
        let (rx, wanted) = rx.map(|rx| (rx.now, rx.wanted)).unzip();
        Self { rx, wanted, ..Self::default() }
    }

    /// A connect begins: it answers every request queued.
    pub(super) fn begin(&mut self) {
        self.take_queued();
        self.was_wanted =
            self.wanted.as_ref().is_some_and(|wanted| is_past(*wanted.borrow(), self.begun));
        self.begun = Some(Instant::now());
    }

    /// When the last connect began.
    pub(super) fn begun(&self) -> Option<Instant> {
        self.begun
    }

    /// Resolves once the next connect is due for a request: at once for one
    /// asked for now, `pace` after the last connect began at the earliest for
    /// one wanted since, so however many want one they are made at that pace.
    pub(super) async fn due(&mut self, pace: Duration) {
        let (wanted, begun) = (self.wanted.clone(), self.begun);
        let wanted_due = async {
            let Some(mut wanted) = wanted else { return std::future::pending().await };
            if wanted.wait_for(|wanted| is_past(*wanted, begun)).await.is_err() {
                return std::future::pending().await;
            }
            if let Some(begun) = begun {
                tokio::time::sleep_until(sip_clock::deadline::after(begun, pace)).await;
            }
        };
        tokio::select! {
            () = self.next() => {}
            () = wanted_due => {}
        }
    }

    /// Resolves once a request still asked for arrives, held for the next
    /// answer; never with no sender left. Cancel-safe: a request received is
    /// held before this returns, with no await between.
    pub(super) async fn next(&mut self) {
        loop {
            let Some(rx) = self.rx.as_mut() else {
                return std::future::pending().await;
            };
            match rx.recv().await {
                Some(reply) if !reply.is_closed() => {
                    self.waiting.push(reply);
                    return;
                }
                Some(_) => {}
                None => self.rx = None,
            }
        }
    }

    /// Hold every request already queued, so the connect starting now answers
    /// them.
    pub(super) fn take_queued(&mut self) {
        if let Some(rx) = self.rx.as_mut() {
            while let Ok(reply) = rx.try_recv() {
                self.waiting.push(reply);
            }
        }
    }

    /// Whether a request still asked for waits on the next connect.
    pub(super) fn pending(&mut self) -> bool {
        self.take_queued();
        self.waiting.retain(|reply| !reply.is_closed());
        !self.waiting.is_empty()
    }

    /// Whether the connect that just ended failed for a request, clearing it.
    pub(super) fn take_failed(&mut self) -> bool {
        std::mem::take(&mut self.failed)
    }

    /// Answer every request held with how the connect went.
    pub(super) fn answer(&mut self, attempt: Attempt) {
        self.failed =
            attempt != Attempt::Connected && (self.was_wanted || !self.waiting.is_empty());
        for reply in std::mem::take(&mut self.waiting) {
            let _ = reply.send(attempt);
        }
    }
}

/// Whether a connect is wanted from an instant past `begun`.
fn is_past(wanted: Option<Instant>, begun: Option<Instant>) -> bool {
    wanted > begun
}

impl super::Puller {
    /// The handle that asks this puller for one connect at once; a later call
    /// replaces the earlier handle's channel.
    pub fn connect_now(&mut self) -> ConnectNow {
        let (handle, rx) = Asks::channel();
        self.asks = Some(rx);
        handle
    }
}
