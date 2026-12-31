//! The driver's loop: a command or a due timer a turn, each turn behind a panic
//! boundary of its own (ADR-0051 §5). A turn cut short costs the one timer it is
//! for: a timer leaves `active` ahead of its queue entry and enters it behind,
//! so whatever step panics leaves no `Key` of a slot another call's timer takes.
//! A call whose timer is lost so ends at its other timers, or as stale at the
//! reaper. A driver that only panics ends ([`PanicRun`]), and its worker with it.

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::{TimerEntry, TimerKey};
use shared_loop::{Handled, PanicRun};
use sip_clock::delay_queue::MAX_DELAY;
use sip_clock::Clock;
use tokio::sync::mpsc;
use tokio_util::time::{delay_queue::Key, DelayQueue};

use super::TimerCmd;
use crate::metrics::B2buaMetrics;
use crate::turn_probe::{SharedStep, TurnProbes};

/// How often the driver re-publishes its gauges when idle, so a backlog of
/// tombstones shows under long-lived timers alone.
const GAUGE_PERIOD: Duration = Duration::from_secs(5);

/// A queued timer.
struct Queued {
    key: TimerKey,
    generation: u64,
    epoch: u64,
    call_ref: String,
    incarnation: Option<String>,
}

/// What a turn of the driver takes.
enum Work {
    Cmd(TimerCmd),
    Due(Queued),
    /// Nothing but the gauges' period.
    Tick,
}

impl Work {
    fn call_ref(&self) -> Option<&str> {
        match self {
            Work::Cmd(
                TimerCmd::Schedule { call_ref, .. }
                | TimerCmd::Cancel { call_ref, .. }
                | TimerCmd::CancelAll { call_ref },
            ) => Some(call_ref),
            Work::Due(due) => Some(&due.call_ref),
            Work::Tick => None,
        }
    }
}

/// Every call's timers.
struct Driver {
    clock: Clock,
    fire_tx: mpsc::UnboundedSender<CallEvent>,
    probe: TurnProbes,
    node: String,
    queue: DelayQueue<Queued>,
    /// The live `(epoch, Key)` per timer. Timer keys repeat across calls: every
    /// call's keepalive is the same call-scoped `Keepalive`. An entry here is
    /// queued, so its `Key` never names a slot taken over since.
    active: HashMap<(String, TimerKey), (u64, Key)>,
    /// The keys of `active` by call, for [`TimerCmd::CancelAll`]; no empty set.
    by_call: HashMap<String, HashSet<TimerKey>>,
    next_epoch: u64,
}

/// Run the driver until every handle is dropped.
pub(super) async fn run(
    clock: Clock,
    mut cmd_rx: mpsc::Receiver<TimerCmd>,
    fire_tx: mpsc::UnboundedSender<CallEvent>,
    metrics: B2buaMetrics,
    (probe, node): (TurnProbes, String),
) {
    let mut driver = Driver {
        clock,
        fire_tx,
        probe,
        node,
        queue: DelayQueue::new(),
        active: HashMap::new(),
        by_call: HashMap::new(),
        next_epoch: 0,
    };
    let mut panics = PanicRun::new("the timers of 32 calls panicked in a row; the driver ends");
    #[expect(clippy::disallowed_methods, reason = "GAUGE_PERIOD is not zero")]
    let mut gauge_tick = tokio::time::interval(GAUGE_PERIOD);
    gauge_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let work = tokio::select! {
            biased;
            cmd = cmd_rx.recv() => match cmd {
                None => break,
                Some(cmd) => Work::Cmd(cmd),
            },
            Some(due) = next_expired(&mut driver.queue), if !driver.queue.is_empty() => {
                Work::Due(due)
            }
            _ = gauge_tick.tick() => Work::Tick,
        };
        let handled = match catch_unwind(AssertUnwindSafe(|| driver.take(&work))) {
            Ok(()) if matches!(work, Work::Due(_)) => Handled::Served,
            Ok(()) => Handled::Taken,
            Err(panic) => {
                metrics.bump_handler_panic();
                let call = work.call_ref().map(str::to_string);
                tracing::error!(
                    node = observe::node(),
                    call_ref = call,
                    "the handling of a call's timer panicked; the timer is lost"
                );
                Handled::Panicked { panic, call }
            }
        };
        panics.note(handled, || work.call_ref().map(str::to_string));
        metrics.set_timer_gauges(driver.queue.len() as u64, driver.active.len() as u64);
    }
}

impl Driver {
    fn take(&mut self, work: &Work) {
        match work {
            Work::Cmd(TimerCmd::Schedule { entry, call_ref, incarnation }) => {
                self.arm(entry, call_ref, incarnation.clone())
            }
            Work::Cmd(TimerCmd::Cancel { call_ref, key }) => self.disarm(call_ref, key),
            Work::Cmd(TimerCmd::CancelAll { call_ref }) => {
                for key in self.by_call.remove(call_ref).unwrap_or_default() {
                    self.unqueue(call_ref, key);
                }
            }
            Work::Due(due) => self.fire(due),
            Work::Tick => {}
        }
    }

    /// Arm `entry`, in place of the instance of its key armed before. The delay
    /// is rebuilt from the absolute wall deadline, which another node's clock may
    /// have stated ([`TimerService::restore`](super::TimerService::restore)).
    fn arm(&mut self, entry: &TimerEntry, call_ref: &str, incarnation: Option<String>) {
        self.unqueue(call_ref, entry.key.clone());
        self.probe.shared_step(&self.node, SharedStep::Arming(call_ref));
        self.next_epoch += 1;
        let epoch = self.next_epoch;
        let queued = Queued {
            key: entry.key.clone(),
            generation: entry.generation,
            epoch,
            call_ref: call_ref.to_string(),
            incarnation,
        };
        let delay = arm_delay(entry.fire_at, self.clock.now_ms());
        let key = sip_clock::delay_queue::insert(&mut self.queue, queued, delay);
        self.active.insert((call_ref.to_string(), entry.key.clone()), (epoch, key));
        self.by_call.entry(call_ref.to_string()).or_default().insert(entry.key.clone());
    }

    /// The timer `key` of the call leaves both tables, and its queue slot is
    /// free at once.
    fn disarm(&mut self, call_ref: &str, key: &TimerKey) {
        self.unqueue(call_ref, key.clone());
        self.unlist(call_ref, key);
    }

    fn unqueue(&mut self, call_ref: &str, key: TimerKey) {
        if let Some((_, slot)) = self.active.remove(&(call_ref.to_string(), key)) {
            self.queue.try_remove(&slot);
        }
    }

    fn unlist(&mut self, call_ref: &str, key: &TimerKey) {
        let Some(keys) = self.by_call.get_mut(call_ref) else { return };
        keys.remove(key);
        if keys.is_empty() {
            self.by_call.remove(call_ref);
        }
    }

    /// Hand `due`, which left the queue, to the router: the live instance of its
    /// key alone, by its epoch, never a superseded one whose removal was missed.
    fn fire(&mut self, due: &Queued) {
        let timer = (due.call_ref.clone(), due.key.clone());
        if self.active.get(&timer).is_none_or(|&(epoch, _)| epoch != due.epoch) {
            return;
        }
        self.active.remove(&timer);
        self.unlist(&due.call_ref, &due.key);
        self.probe.shared_step(&self.node, SharedStep::Firing(&due.call_ref));
        let (call_ref, key) = timer;
        let _ = self.fire_tx.send(CallEvent::Timer {
            key,
            generation: due.generation,
            call_ref,
            incarnation: due.incarnation.clone(),
        });
    }
}

/// The delay from `now_ms` to the absolute deadline `fire_at`: zero when past
/// due, at most [`MAX_DELAY`]. A deadline further out — a replicated `fire_at`
/// read against a skewed or corrupt clock, a configured duration past a year —
/// arms there ([`sip_clock::delay_queue`]).
fn arm_delay(fire_at: i64, now_ms: i64) -> Duration {
    let ms = u64::try_from(fire_at.saturating_sub(now_ms)).unwrap_or(0);
    Duration::from_millis(ms).min(MAX_DELAY)
}

/// Await the next expired timer, `None` from an empty queue. Only polled
/// while the queue is non-empty (an empty `DelayQueue` resolves to
/// `Ready(None)` and would busy-spin `select!`).
async fn next_expired(q: &mut DelayQueue<Queued>) -> Option<Queued> {
    std::future::poll_fn(|cx| q.poll_expired(cx)).await.map(|e| e.into_inner())
}
