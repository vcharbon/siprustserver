//! What the router loop takes next. The keepalive lane, when the transaction
//! layer runs one, comes first: an out-of-dialog OPTIONS waits for the turn
//! in progress, never behind queued events. After an OPTIONS turn, other work
//! that is ready comes first for one turn, so a steady stream of OPTIONS never
//! starves the rest: an OPTIONS waits at most for the turn in progress and,
//! when that turn was itself an OPTIONS and other work is ready, one more
//! turn. Among themselves the other sources keep `select!`'s fairness: the
//! transaction event queue, the timer fires, the re-entry channel, the
//! fail-back commands, what readmission releases and the thaw hold falling
//! due. A bulk reclaim's next batch, while a pass runs, comes right after the
//! keepalive lane, but after a batch turn every other source that is ready
//! comes first for one turn: the pass takes every other turn at most under
//! load, and work waits for one batch at most. The unattributed lane,
//! when the layer runs one, comes last: a request that names no call is taken
//! only while every other source has nothing ready, so a flood of them delays
//! no work of a call (ADR-0050 §13). A source whose senders are all gone
//! retires. While the event-queue gate refuses, an idle loop
//! reads it again every [`GATE_REREAD`], so the state the transaction layer
//! reads on each new INVITE's arrival follows the queue with no traffic
//! taken; the router task stays the gate's one writer. A loop that takes
//! nothing for [`ROUTER_TICK`] ticks: it tells the thaw fence how long it
//! stood since its last stamp, stamps the router's pulse and waits again, so
//! the pulse's age bounds an idle wait too, and an idle router the runtime no
//! longer polls reads stalled.

use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_txn::{TransactionEvent, TransactionEvents};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::readmission::ReadmissionGate;
use super::thaw_hold::ThawHold;
use super::txn_event::Arrival;
use super::{txn_event, ReplCommand, RouterCtx, Work};

/// How often an idle loop reads a refusing event-queue gate again.
const GATE_REREAD: Duration = Duration::from_millis(100);

/// The longest a loop waits for work before it ticks.
pub(crate) const ROUTER_TICK: Duration = Duration::from_millis(250);

/// What the loop takes next.
pub(super) enum Taken {
    /// An out-of-dialog OPTIONS from the keepalive lane.
    Keepalive(TransactionEvent),
    /// Any other work.
    Work(Work),
    /// The transaction layer is gone: the loop ends.
    Closed,
}

/// One poll's outcome, a source retiring included.
enum Next {
    Keepalive(Option<TransactionEvent>),
    Unattributed(Option<TransactionEvent>),
    Work(Work),
    TxnClosed,
    TimersClosed,
    ReentryClosed,
    ReplClosed,
    /// The refusing gate is due another reading.
    GateDue,
    /// Nothing taken for [`ROUTER_TICK`].
    Tick,
}

/// The router loop's sources.
pub(super) struct Inbox {
    txn_rx: TransactionEvents,
    keepalive: Option<mpsc::Receiver<TransactionEvent>>,
    unattributed: Option<mpsc::Receiver<TransactionEvent>>,
    timer_rx: mpsc::UnboundedReceiver<CallEvent>,
    timers_open: bool,
    reentry_rx: mpsc::UnboundedReceiver<CallEvent>,
    reentry_open: bool,
    repl_rx: Option<mpsc::UnboundedReceiver<ReplCommand>>,
    /// Whether the last turn taken was an OPTIONS from the lane.
    after_keepalive: bool,
    /// Whether the last turn taken was a bulk reclaim batch.
    after_batch: bool,
    /// When a refusing gate is due another reading, kept across turns.
    gate_due: Option<Instant>,
}

impl Inbox {
    pub(super) fn new(
        mut txn_rx: TransactionEvents,
        timer_rx: mpsc::UnboundedReceiver<CallEvent>,
        reentry_rx: mpsc::UnboundedReceiver<CallEvent>,
        repl_rx: Option<mpsc::UnboundedReceiver<ReplCommand>>,
    ) -> Self {
        let keepalive = txn_rx.take_keepalive_lane();
        let unattributed = txn_rx.take_unattributed_lane();
        Self {
            txn_rx,
            keepalive,
            unattributed,
            timer_rx,
            timers_open: true,
            reentry_rx,
            reentry_open: true,
            repl_rx,
            after_keepalive: false,
            after_batch: false,
            gate_due: None,
        }
    }

    /// The next thing the loop takes; a bulk reclaim batch among them while
    /// `batch_due`.
    pub(super) async fn next(
        &mut self,
        ctx: &RouterCtx,
        readmission: &mut ReadmissionGate,
        thaw: &ThawHold,
        batch_due: bool,
    ) -> Taken {
        let mut tick_due = sip_clock::deadline::from_now(ROUTER_TICK);
        loop {
            let Self {
                txn_rx,
                keepalive,
                unattributed,
                timer_rx,
                timers_open,
                reentry_rx,
                reentry_open,
                repl_rx,
                after_keepalive,
                after_batch,
                gate_due,
            } = self;
            let refusing = ctx.readiness.queue_gate().is_some_and(|gate| gate.refusing_now());
            *gate_due = refusing
                .then(|| gate_due.unwrap_or_else(|| sip_clock::deadline::from_now(GATE_REREAD)));
            let others = next_other(
                *gate_due,
                ctx,
                txn_rx,
                (timer_rx, *timers_open),
                (reentry_rx, *reentry_open),
                (repl_rx, readmission),
                thaw,
            );
            let tick = tokio::time::sleep_until(tick_due);
            let batch = batch_when(batch_due);
            let next = if *after_keepalive {
                tokio::select! {
                    biased;
                    next = others => next,
                    ev = next_on_lane(keepalive) => Next::Keepalive(ev),
                    () = batch => Next::Work(Work::BulkBatch),
                    ev = next_on_lane(unattributed) => Next::Unattributed(ev),
                    () = tick => Next::Tick,
                }
            } else if *after_batch {
                tokio::select! {
                    biased;
                    ev = next_on_lane(keepalive) => Next::Keepalive(ev),
                    next = others => next,
                    () = batch => Next::Work(Work::BulkBatch),
                    ev = next_on_lane(unattributed) => Next::Unattributed(ev),
                    () = tick => Next::Tick,
                }
            } else {
                tokio::select! {
                    biased;
                    ev = next_on_lane(keepalive) => Next::Keepalive(ev),
                    () = batch => Next::Work(Work::BulkBatch),
                    next = others => next,
                    ev = next_on_lane(unattributed) => Next::Unattributed(ev),
                    () = tick => Next::Tick,
                }
            };
            match next {
                Next::Keepalive(Some(ev)) => {
                    (self.after_keepalive, self.after_batch) = (true, false);
                    return Taken::Keepalive(ev);
                }
                Next::Keepalive(None) => self.keepalive = None,
                Next::Unattributed(Some(ev)) => {
                    (self.after_keepalive, self.after_batch) = (false, false);
                    return Taken::Work(txn_event::work(ev, ctx.clock.now_ms()));
                }
                Next::Unattributed(None) => self.unattributed = None,
                Next::Work(work) => {
                    self.after_keepalive = false;
                    self.after_batch = matches!(work, Work::BulkBatch);
                    return Taken::Work(work);
                }
                Next::TxnClosed => return Taken::Closed,
                Next::TimersClosed => self.timers_open = false,
                Next::ReentryClosed => self.reentry_open = false,
                Next::ReplClosed => self.repl_rx = None,
                Next::GateDue => {
                    self.gate_due = None;
                    if let Some(gate) = ctx.readiness.queue_gate() {
                        gate.read();
                    }
                }
                Next::Tick => {
                    if let Some(fence) = &ctx.thaw {
                        fence.router_woke(ctx.router_pulse.age());
                    }
                    ctx.router_pulse.ticked();
                    tick_due = sip_clock::deadline::from_now(ROUTER_TICK);
                }
            }
        }
    }
}

/// The next work of every source but the lane, fair among them, or the
/// refusing gate's reading falling due at `gate_due`. An event taken from the
/// transaction queue has the event-queue gate read the queue: a backlog that
/// drains between two probes still restarts its hold.
async fn next_other(
    gate_due: Option<Instant>,
    ctx: &RouterCtx,
    txn_rx: &mut TransactionEvents,
    (timer_rx, timers_open): (&mut mpsc::UnboundedReceiver<CallEvent>, bool),
    (reentry_rx, reentry_open): (&mut mpsc::UnboundedReceiver<CallEvent>, bool),
    (repl_rx, readmission): (
        &mut Option<mpsc::UnboundedReceiver<ReplCommand>>,
        &mut ReadmissionGate,
    ),
    thaw: &ThawHold,
) -> Next {
    tokio::select! {
        ev = txn_rx.recv() => match ev {
            Some(ev) => {
                if let Some(gate) = ctx.readiness.queue_gate() {
                    gate.read();
                }
                Next::Work(txn_event::work(ev, ctx.clock.now_ms()))
            }
            None => Next::TxnClosed,
        },
        ev = timer_rx.recv(), if timers_open => match ev {
            Some(ev) => Next::Work(Work::Event(ev, Arrival::default())),
            None => Next::TimersClosed,
        },
        ev = reentry_rx.recv(), if reentry_open => match ev {
            Some(ev) => Next::Work(Work::Event(ev, Arrival::default())),
            None => Next::ReentryClosed,
        },
        cmd = next_fail_back(repl_rx) => match cmd {
            Some(cmd) => Next::Work(Work::Repl(cmd)),
            // No current wiring reaches it: the supervisor the router's
            // readiness holds keeps a sender.
            None => Next::ReplClosed,
        },
        cmds = readmission.released() => Next::Work(Work::Released(cmds)),
        () = thaw.due(ctx) => Next::Work(Work::Thawed),
        () = sleep_until(gate_due), if gate_due.is_some() => Next::GateDue,
    }
}

/// The next event of a lane; pending forever when there is no lane, `None`
/// once it closed.
async fn next_on_lane(
    lane: &mut Option<mpsc::Receiver<TransactionEvent>>,
) -> Option<TransactionEvent> {
    match lane {
        Some(lane) => lane.recv().await,
        None => std::future::pending().await,
    }
}

/// Ready at once while `due`; pending forever otherwise.
async fn batch_when(due: bool) {
    if !due {
        std::future::pending::<()>().await;
    }
}

/// Until `at`; pending forever when there is none.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The next fail-back command; pending forever when no receiver exists.
async fn next_fail_back(
    rx: &mut Option<mpsc::UnboundedReceiver<ReplCommand>>,
) -> Option<ReplCommand> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}
