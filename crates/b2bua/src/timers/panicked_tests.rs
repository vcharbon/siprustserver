//! One call's timer whose handling panics costs that timer only (ADR-0051 §5):
//! the driver every call shares goes on arming and firing the others'.

use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use call::{TimerEntry, TimerKey, TimerType};
use sip_clock::Clock;
use tokio::sync::mpsc::UnboundedReceiver;

use super::TimerService;
use crate::metrics::B2buaMetrics;
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics on each firing of a poison call's timer and on each arming of it past
/// its first instance.
struct PanicsOnPoison(B2buaMetrics);

impl TurnProbe for PanicsOnPoison {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let poisoned = match step {
            SharedStep::Arming(call_ref) => {
                call_ref.starts_with("poison") && self.0.timer_queue_len() > 0
            }
            SharedStep::Firing(call_ref) => call_ref.starts_with("poison"),
            _ => false,
        };
        assert!(!poisoned, "probe: the timer's handling panics");
    }
}

/// A driver whose handling of a poison call's timers panics.
struct Poisoned {
    timers: TimerService,
    fires: UnboundedReceiver<CallEvent>,
    metrics: B2buaMetrics,
}

impl Poisoned {
    fn driver() -> Self {
        let metrics = B2buaMetrics::new();
        let probe = TurnProbes::new(Arc::new(PanicsOnPoison(metrics.clone())));
        let probed = (probe, "w0".to_string());
        let (timers, fires) =
            TimerService::spawn_probed(Clock::test_at(0), metrics.clone(), probed);
        Self { timers, fires, metrics }
    }

    /// Arm the keepalive of `call_ref`, due at `fire_at`.
    async fn arm(&self, call_ref: &str, fire_at: i64) {
        let key = TimerKey::call(TimerType::Keepalive);
        self.timers
            .schedule(TimerEntry { key, generation: 1, fire_at }, call_ref.into(), None)
            .await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// The calls whose timers fire within `ms`.
    async fn fired(&mut self, ms: u64) -> Vec<String> {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        let mut fired = Vec::new();
        while let Ok(CallEvent::Timer { call_ref, .. }) = self.fires.try_recv() {
            fired.push(call_ref);
        }
        fired
    }
}

/// The instance the poisoned arming replaced left its slot, which another call's
/// timer takes: no disarming of the poison call's reaches it.
#[tokio::test(start_paused = true)]
async fn an_arming_that_panics_leaves_the_other_calls_timers() {
    let mut d = Poisoned::driver();
    d.arm("poison", 60_000).await;
    d.arm("poison", 70_000).await;
    d.arm("other", 1_000).await;
    d.timers.cancel("poison".into(), TimerKey::call(TimerType::Keepalive)).await;
    d.timers.cancel_all("poison".into()).await;
    assert_eq!(d.fired(2_000).await, ["other"]);
    assert_eq!(d.metrics.handler_panics_total(), 1);
    assert_eq!((d.metrics.timer_queue_len(), d.metrics.timer_live()), (0, 0), "nothing stays");
}

#[tokio::test(start_paused = true)]
async fn a_firing_that_panics_leaves_the_other_calls_timers() {
    let mut d = Poisoned::driver();
    d.arm("poison", 1_000).await;
    d.arm("other", 1_000).await;
    d.arm("later", 3_000).await;
    assert_eq!(d.fired(2_000).await, ["other"]);
    assert_eq!(d.fired(2_000).await, ["later"]);
    assert_eq!(d.metrics.handler_panics_total(), 1);
    assert_eq!((d.metrics.timer_queue_len(), d.metrics.timer_live()), (0, 0), "nothing stays");
}

/// One call never ends the driver, however many of its timers panic; a driver
/// every call's timers panic ends, for its worker to restart.
#[tokio::test(start_paused = true)]
async fn only_the_timers_of_many_calls_end_the_driver() {
    let mut d = Poisoned::driver();
    for _ in 0..100 {
        d.arm("poison", 0).await;
    }
    assert!(!d.timers.task().is_finished(), "one call's timers alone panicked");
    for call in 0..32 {
        d.arm(&format!("poison-{call}"), 0).await;
    }
    d.fired(10).await;
    assert!(d.timers.task().is_finished(), "a driver that only panics is dead");
}
