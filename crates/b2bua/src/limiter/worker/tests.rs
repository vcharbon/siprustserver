use std::sync::mpsc as std_mpsc;
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use crate::limiter::{LimiterEntry, LimiterHeld, RefreshAnswer, RefreshCall, ReleaseAnswer};

/// How long the test's blocked runtime waits for a release to reach the
/// limiter: a passing run hears it in microseconds.
const HEARD_WITHIN: Duration = Duration::from_secs(5);

/// A limiter that tells the test each release request's keys.
struct Heard(Mutex<std_mpsc::Sender<Vec<String>>>);

#[async_trait]
impl CallLimiter for Heard {
    fn admit_budget(&self) -> Duration {
        crate::limiter::LOCAL_ADMIT_BUDGET
    }

    async fn admit(
        &self,
        _: &str,
        _: u64,
        _: &LimiterHeld,
        _: &[LimiterEntry],
        _: bool,
    ) -> AdmitOutcome {
        AdmitOutcome::NotSent
    }
    async fn release(&self, keys: &[String]) -> ReleaseAnswer {
        let _ = self.0.lock().expect("the sender locks").send(keys.to_vec());
        ReleaseAnswer::Released
    }
    async fn refresh(&self, _: &[RefreshCall]) -> RefreshAnswer {
        RefreshAnswer::Unavailable
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// A current-thread runtime on a thread of its own, as the control thread
/// is: its handle.
fn runtime_apart() -> tokio::runtime::Handle {
    let (up, is_up) = std_mpsc::channel();
    std::thread::Builder::new()
        .name("apart".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime apart builds");
            let _ = up.send(runtime.handle().clone());
            runtime.block_on(std::future::pending::<()>());
        })
        .expect("the thread apart starts");
    is_up.recv().expect("the runtime apart is up")
}

/// A release queued while the core's own runtime never polls again leaves on
/// the runtime `release_on` names: the limiter hears it.
#[test]
fn a_release_leaves_from_the_runtime_it_is_sent_on_while_the_core_runtime_is_blocked() {
    let apart = runtime_apart();
    let (heard, hears) = std_mpsc::channel();
    let core = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the core's runtime builds");
    let got = core.block_on(async move {
        let limiter: Arc<dyn CallLimiter> = Arc::new(Heard(Mutex::new(heard)));
        let (reentry, _events) = mpsc::unbounded_channel();
        let config = B2buaConfig::default();
        let (worker, _tasks) =
            LimiterWorker::start(limiter, &config, B2buaMetrics::new(), reentry, Some(&apart));
        worker.release("k1");
        hears.recv_timeout(HEARD_WITHIN)
    });
    assert_eq!(got.ok(), Some(vec!["k1".to_string()]), "the limiter heard the release");
}
