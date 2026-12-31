//! Quiesce-aware drain: wait for a node's live work to clear or for its peers to
//! hold it, bounded by a grace deadline, then flush the node's limiter release
//! queue. No clean exit comes before the node's accept window has closed;
//! then a node with no live calls exits at once, and a withdrawn node, or one
//! past its window, whose backups hold every live call exits as soon as a
//! floor has passed; anything
//! else is capped at `grace` and its residual is reported, never silently cut
//! without a number. At the grace the calls no peer holds are ended
//! ([`DrainInputs::end_unheld`]), and the drain waits for them to leave
//! within the flush bound, discharging off the wire, halfway through it, an
//! ending that has not left (ADR-0055 §3).
//!
//! The inputs are four closures ([`DrainInputs`]) and three durations
//! ([`DrainBounds`]); the interface is one async function over them — the
//! poll loop, the deadline arithmetic, the release flush and the
//! immediate-return shortcut all live behind it, so the runner's shutdown path
//! stays a single call. A clean exit (quiescent, caught up) is taken at a
//! moment verified after the flush, since the node serves its calls while it
//! flushes. The exit is named ([`DrainExit`]) so "the peers were behind" is
//! visible and never read as a clean drain (ADR-0031 D2). Rides `tokio::time`
//! directly, so `#[tokio::test(start_paused = true)]` drives it exactly like
//! every other behavioural timer in the tree.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::limiter::release_queue::ReleaseFlush;

/// How often the drain re-reads its inputs while waiting. Small enough that a
/// node which clears its last call mid-grace exits promptly, not at the next
/// big tick.
const DRAIN_POLL: Duration = Duration::from_millis(100);

/// How often the exit is looked at once the links ended: what a front proxy keeps for the
/// backup waits for it.
const LEFT_POLL: Duration = Duration::from_millis(2);

/// An owned, clone-cheap probe the drain reads on each poll tick. Owned so the
/// wait can outlive the caller's borrow of whatever it reads.
pub type Probe<T> = Arc<dyn Fn() -> T + Send + Sync>;

/// What the grace's end of the calls no peer holds reached.
pub struct GraceEnd {
    /// How many calls it handed to their ending.
    pub ended: usize,
    /// How many of those are still resident.
    pub left: Probe<usize>,
    /// Discharge, off the wire, those still resident: their record closed and
    /// their holds released, nothing sent.
    pub discharge_left: Probe<()>,
}

impl GraceEnd {
    /// Nothing ended.
    pub fn none() -> Self {
        Self { ended: 0, left: Arc::new(|| 0), discharge_left: Arc::new(|| ()) }
    }
}

/// Ends, at the grace, each live call no peer holds.
pub type EndUnheld = Arc<dyn Fn() -> GraceEnd + Send + Sync>;

/// The worker's limiter release flush, bounded by the duration it is given.
pub type ReleaseFlusher =
    Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ReleaseFlush> + Send>> + Send + Sync>;

/// The end of a worker's links, bounded by the duration it is given; answers whether it had
/// one.
pub type LinksEnder =
    Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Why the drain returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainExit {
    /// Every live call cleared — the node holds nothing.
    Quiescent,
    /// The node is withdrawn from routing, or past its accept window, and, for
    /// every live call, the peer that holds the other copy has applied this
    /// node's changelog head (ADR-0031 D2): a *replicated* crash,
    /// deliberately, with calls still live.
    CaughtUp,
    /// The grace elapsed with calls still live on a node that is **not**
    /// withdrawn: quiescence-or-grace, as for any non-orchestrated shutdown.
    Grace,
    /// The grace elapsed on a **withdrawn** node whose peers never reported
    /// holding its live calls — a flush window was lost, and must be visible.
    GracePeersBehind,
}

impl DrainExit {
    /// Quiescent or caught up: nothing is abandoned unheld.
    pub fn is_clean(self) -> bool {
        matches!(self, DrainExit::Quiescent | DrainExit::CaughtUp)
    }

    /// Every exit, in declaration order.
    pub const ALL: [DrainExit; 4] =
        [DrainExit::Quiescent, DrainExit::CaughtUp, DrainExit::Grace, DrainExit::GracePeersBehind];

    /// The snake_case reason label — the metric's `reason` value and the log field.
    pub const fn label(self) -> &'static str {
        match self {
            DrainExit::Quiescent => "quiescent",
            DrainExit::CaughtUp => "caught_up",
            DrainExit::Grace => "grace",
            DrainExit::GracePeersBehind => "grace_peers_behind",
        }
    }
}

/// What the drain returned with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainOutcome {
    /// Why it returned.
    pub exit: DrainExit,
    /// Live calls and new calls admitted and not born yet at the exit — `0` for
    /// [`DrainExit::Quiescent`], the count the node is about to abandon
    /// otherwise.
    pub residual: usize,
    /// How long the drain waited, its release flushes included.
    pub elapsed: Duration,
    /// What its release flushes did, summed.
    pub release_flush: ReleaseFlush,
}

/// The three things the drain reads, each on every poll tick.
pub struct DrainInputs {
    /// Live calls this node is serving, and new calls admitted and not born
    /// yet.
    pub active: Probe<usize>,
    /// Whether every live call's other copy is held by a peer that has applied
    /// this node's changelog head (ADR-0031 D2).
    pub backups_caught_up: Probe<bool>,
    /// Whether this node has observed its own withdrawal from routing
    /// (ADR-0031 D6): nothing new can arrive, as past a closed accept window.
    pub withdrawn: Probe<bool>,
    /// Where the node stands against its accept window
    /// ([`DrainBounds::accept`]): no clean exit is taken while it is open, so
    /// a call placed on the node in that window is served; once closed the
    /// node refuses every new call, so nothing new can arrive, as on its
    /// withdrawal.
    pub accept_window: Probe<AcceptWindow>,
    /// Flush the worker's limiter release queue, and the command queue of
    /// the media relay a worker given one holds, before an exit; answers
    /// what the limiter's flush did.
    pub flush_releases: ReleaseFlusher,
    /// Asks the front proxies for no more on their links and serves what they had written,
    /// within the duration it is given; at once on a worker with no link.
    pub end_links: LinksEnder,
    /// Releases the worker's queues still have to send (none once they are
    /// stopped): an exit is taken only with none.
    pub releases_waiting: Probe<usize>,
    /// Entries the calls' outboxes still have to send, each within the sync
    /// cap (ADR-0055 §3), and the tasks ending calls whose replicas expired,
    /// which no other node ends: an exit is taken only with none.
    pub outboxes_waiting: Probe<usize>,
    /// Run when the grace expires with calls live: an established call no
    /// peer holds is ended where it stands, its record closed and
    /// nothing sent; a call in setup is aborted, its caller answered and a
    /// ringing callee CANCELled (ADR-0055 §3, ADR-0022). A call a peer holds
    /// a copy of, current or stale, is left to it. An ending still resident
    /// halfway through the flush bound is discharged off the wire.
    pub end_unheld: EndUnheld,
}

impl DrainInputs {
    /// Build the inputs from three closures.
    pub fn new(
        active: impl Fn() -> usize + Send + Sync + 'static,
        backups_caught_up: impl Fn() -> bool + Send + Sync + 'static,
        withdrawn: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            active: Arc::new(active),
            backups_caught_up: Arc::new(backups_caught_up),
            withdrawn: Arc::new(withdrawn),
            accept_window: Arc::new(|| AcceptWindow::Unopened),
            flush_releases: Arc::new(|_| Box::pin(async { ReleaseFlush::default() })),
            end_links: Arc::new(|_| Box::pin(async { false })),
            releases_waiting: Arc::new(|| 0),
            outboxes_waiting: Arc::new(|| 0),
            end_unheld: Arc::new(GraceEnd::none),
        }
    }

    /// These inputs with `window` as the accept window's reading (the
    /// default reads it unopened).
    pub fn with_accept_window(
        mut self,
        window: impl Fn() -> AcceptWindow + Send + Sync + 'static,
    ) -> Self {
        self.accept_window = Arc::new(window);
        self
    }

    /// These inputs with `waiting` as the outbox entries left to send (the
    /// default reads none).
    pub fn with_outboxes_waiting(
        mut self,
        waiting: impl Fn() -> usize + Send + Sync + 'static,
    ) -> Self {
        self.outboxes_waiting = Arc::new(waiting);
        self
    }

    /// These inputs with `waiting` as the release queue's depth (the default
    /// reads none).
    pub fn with_releases_waiting(
        mut self,
        waiting: impl Fn() -> usize + Send + Sync + 'static,
    ) -> Self {
        self.releases_waiting = Arc::new(waiting);
        self
    }

    /// These inputs with `end` ending the links (the default has none to end).
    pub fn with_links_ended_by(
        mut self,
        end: impl Fn(Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync + 'static,
    ) -> Self {
        self.end_links = Arc::new(end);
        self
    }

    /// These inputs with `flush` as the release flush (the default flushes
    /// nothing).
    pub fn with_release_flush(
        mut self,
        flush: impl Fn(Duration) -> Pin<Box<dyn Future<Output = ReleaseFlush> + Send>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.flush_releases = Arc::new(flush);
        self
    }
}

/// A draining node's accept window, as the drain reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptWindow {
    /// No window was opened: the node refuses no new call for its drain.
    Unopened,
    /// The node still accepts a new call that reaches it.
    Open,
    /// The window has ended: every new call is refused.
    Closed,
}

/// The bounds of a planned exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainBounds {
    /// The ceiling of the wait for the live calls: it never returns later
    /// than this.
    pub grace: Duration,
    /// The accept window W: from the instant the node latched `Draining`, it
    /// accepts a new INVITE that reaches it for this long, then answers each
    /// with a bare 503, and it takes no clean exit before the window ends. The
    /// node's drain opens it ([`B2buaCore::drain`](crate::B2buaCore::drain));
    /// [`drain_until_quiescent`] reads the window through
    /// [`DrainInputs::accept_window`].
    pub accept: Duration,
    /// The floor a [`DrainExit::CaughtUp`] exit waits out, so a request routed
    /// before the withdrawal reached the proxy is still served (ADR-0031 D2).
    pub floor: Duration,
    /// The most one release flush waits for the limiter release queue to
    /// empty; the drain never returns later than `grace + release_flush`,
    /// or `grace + 2 × release_flush` when its grace ended calls, each flush
    /// that gave a relay command up waiting `anchor::GIVEN_UP_RECORDS` more
    /// at most for its media records.
    pub release_flush: Duration,
    /// The most the CDR sink's close waits, after the drain, for the records
    /// it holds (`CdrWriter::close`); the drain itself does not read it.
    pub cdr_flush: Duration,
    /// The most the drained close waits, after the CDR close, for its peers
    /// to read the changelog head (`B2buaCore::close_drained`); the drain
    /// itself does not read it.
    pub head_read: Duration,
}

/// Latch nothing here — the caller has already moved the node to `Draining` (so
/// the proxy is steering new calls away). Once the node's accept window has
/// closed, this waits for the first of: the live calls clearing, a withdrawn
/// node's backups holding them past the floor, or the grace; then flushes the
/// release queue within `release_flush`, and ends the links of the front proxies
/// ([`DrainInputs::end_links`]) with what is left of the grace plus the flush bound: all the
/// flush did not take, so nothing after one that begins at the grace and runs to its bound.
/// An exit is taken only if it still holds once both are done (a clean exit's
/// condition, and an empty release queue); otherwise the wait goes on, and the
/// drain never returns later than the grace plus the flush bound, where what
/// is still queued is given up. At the grace the calls no peer holds are
/// ended ([`DrainInputs::end_unheld`]); the exit stays the grace's, its
/// residual the live calls the grace found, and it waits, within the flush
/// bound, for those endings to leave the node, then flushes their releases
/// within a flush bound of their own: such a drain returns by the grace plus
/// twice the flush bound.
pub async fn drain_until_quiescent(inputs: DrainInputs, bounds: DrainBounds) -> DrainOutcome {
    let start = tokio::time::Instant::now();
    let deadline = start + bounds.grace;
    let floor_at = start + bounds.floor;
    let mut ceiling = deadline + bounds.release_flush;
    let mut poll = DRAIN_POLL;
    let mut flushed = ReleaseFlush::default();
    let flush = async |flushed: &mut ReleaseFlush, within: Duration| {
        let flush = (inputs.flush_releases)(within).await;
        flushed.queued += flush.queued;
        flushed.given_up += flush.given_up;
        flushed.elapsed += flush.elapsed;
    };
    // The grace's exit and residual, pinned once it ended calls no peer held:
    // their leaving clears the node, which is never read as a clean exit.
    let mut graced: Option<(DrainExit, usize)> = None;
    loop {
        let now = tokio::time::Instant::now();
        if graced.is_none() {
            if let (Some(exit), live) = exit_at(&inputs, now, floor_at, deadline) {
                if !exit.is_clean() {
                    let end = (inputs.end_unheld)();
                    if end.ended > 0 {
                        graced = Some((exit, live));
                        wait_left(&*end.left, deadline + bounds.release_flush / 2).await;
                        if (end.left)() > 0 {
                            (end.discharge_left)();
                            wait_left(&*end.left, ceiling).await;
                        }
                        // The ended calls' releases get a flush bound of their own.
                        ceiling = tokio::time::Instant::now() + bounds.release_flush;
                        continue;
                    }
                }
            }
        }
        if graced.is_some() || exit_at(&inputs, now, floor_at, deadline).0.is_some() {
            flush(&mut flushed, bounds.release_flush.min(ceiling.saturating_duration_since(now)))
                .await;
            let left = ceiling.saturating_duration_since(tokio::time::Instant::now());
            if (inputs.end_links)(left).await {
                poll = LEFT_POLL;
            }
            // The node served its calls while it flushed: a clean exit must
            // still hold; past the deadline an exit always stands.
            let now = tokio::time::Instant::now();
            let (exit, live) = match graced {
                Some((exit, live)) => (Some(exit), live),
                None => exit_at(&inputs, now, floor_at, deadline),
            };
            if let Some(exit) = exit.filter(|e| e.is_clean() || now >= deadline) {
                if (inputs.releases_waiting)() > 0 || (inputs.outboxes_waiting)() > 0 {
                    if now < ceiling {
                        // A release queued after the flush emptied the queue,
                        // or an outbox entry not yet sent: flush again, one
                        // poll later at most.
                        tokio::time::sleep(poll.min(ceiling - now)).await;
                        continue;
                    }
                    flush(&mut flushed, Duration::ZERO).await;
                }
                return DrainOutcome {
                    exit,
                    residual: live,
                    elapsed: start.elapsed(),
                    release_flush: flushed,
                };
            }
        }
        // Never overshoot the deadline, and land exactly on the floor: a node
        // that won't quiesce reaches its grace *at* the grace, and one whose
        // peers are already current exits *at* the floor, not a tick late.
        let now = tokio::time::Instant::now();
        let mut wait = poll.min(deadline.saturating_duration_since(now));
        if floor_at > now {
            wait = wait.min(floor_at - now);
        }
        tokio::time::sleep(wait).await;
    }
}

/// Wait, one poll at a time, until the calls the grace ended have left the
/// node (`left` reads none) or the ceiling is reached.
async fn wait_left(left: &(dyn Fn() -> usize + Send + Sync), ceiling: tokio::time::Instant) {
    loop {
        let now = tokio::time::Instant::now();
        if left() == 0 || now >= ceiling {
            return;
        }
        tokio::time::sleep(DRAIN_POLL.min(ceiling - now)).await;
    }
}

/// The exit the inputs name at `now`, if any, and the live calls read.
fn exit_at(
    inputs: &DrainInputs,
    now: tokio::time::Instant,
    floor_at: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> (Option<DrainExit>, usize) {
    let live = (inputs.active)();
    let window = (inputs.accept_window)();
    if window == AcceptWindow::Open && now < deadline {
        return (None, live);
    }
    if live == 0 {
        return (Some(DrainExit::Quiescent), 0);
    }
    let withdrawn = (inputs.withdrawn)();
    let nothing_new = withdrawn || window == AcceptWindow::Closed;
    if nothing_new && now >= floor_at && (inputs.backups_caught_up)() {
        return (Some(DrainExit::CaughtUp), live);
    }
    // A withdrawn node reaching the grace lost a flush window; a node that is
    // not withdrawn simply still has calls (quiescence-or-grace).
    let grace = if withdrawn { DrainExit::GracePeersBehind } else { DrainExit::Grace };
    ((now >= deadline).then_some(grace), live)
}

#[cfg(test)]
mod tests;
