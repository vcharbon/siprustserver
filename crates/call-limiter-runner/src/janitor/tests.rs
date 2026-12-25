use std::sync::{Arc, Mutex};

use call_limiter::wire::AdmitEntry;
use call_limiter::{AdmitResult, CallStore, LimiterConfig};
use sip_clock::Clock;
use task_restart::RESTART_DELAY;

use super::*;

const LEASE_SEC: i64 = 10;
const PAST_THE_LEASE: Duration = Duration::from_secs(20);
const PERIOD: Duration = Duration::from_secs(60);

/// The first pass panics before it sweeps. The next one, a restart delay
/// later, drops the set that had lapsed, and the one a period after it the set
/// that lapsed meanwhile. The sets dropped are read off the passes alone:
/// every other read of the store sweeps it first.
#[tokio::test(start_paused = true)]
async fn a_pass_that_panics_is_counted_and_the_next_ones_drop_the_lapsed_sets() {
    let store = Arc::new(CallStore::new(LimiterConfig { lease_sec: LEASE_SEC }, Clock::test_at(0)));
    let entries = [AdmitEntry { id: "trunk".into(), limit: 2 }];
    assert_eq!(store.admit("first", 1, &entries, false), AdmitResult::Admitted);
    tokio::time::sleep(PAST_THE_LEASE).await;

    let passes: Arc<Mutex<Vec<Option<u64>>>> = Arc::default();
    let (swept, recorded) = (store.clone(), passes.clone());
    let janitor = spawn(PERIOD, move || {
        if recorded.lock().unwrap().is_empty() {
            recorded.lock().unwrap().push(None);
            panic!("expected: the first pass panics");
        }
        let lapsed = swept.sweep_now();
        recorded.lock().unwrap().push(Some(lapsed));
        lapsed
    });
    tokio::time::sleep(RESTART_DELAY * 2).await;
    assert_eq!(*passes.lock().unwrap(), [None, Some(1)], "what each pass dropped");
    let exposition = prometheus_text();
    assert!(
        exposition.lines().any(|line| line == r#"limiter_task_restarts_total{task="janitor"} 1"#),
        "the panicked pass is counted: {exposition}"
    );

    assert_eq!(store.admit("second", 1, &entries, false), AdmitResult::Admitted);
    tokio::time::sleep(PERIOD).await;
    assert_eq!(*passes.lock().unwrap(), [None, Some(1), Some(1)], "what each pass dropped");
    janitor.abort();
}
