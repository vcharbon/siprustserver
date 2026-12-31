//! A loop whose thread is held by one slow poll, on real threads: a runtime of
//! two, one of them kept busy while the loop spends its budget on the other,
//! then let go as the slow poll begins there. The loop goes on meanwhile when
//! the free thread takes it up.

#![allow(clippy::expect_used)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// How long a slow poll waits for what a loop still able to run shows it: far
/// past any delay a loaded machine adds.
const SLOW: Duration = Duration::from_secs(5);

/// Run `scene` as a task of a runtime of two threads with no LIFO slot, as the
/// worker binaries run on, the other thread held until a
/// [slow poll](Busy::hold_this_one).
pub fn on_one_of_two_threads<F, Fut>(scene: F) -> Fut::Output
where
    F: FnOnce(Busy) -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send,
{
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let runtime = builder.worker_threads(2).enable_all().disable_lifo_slot().build();
    let runtime = runtime.expect("the runtime builds");
    let output = runtime.block_on(async {
        let busy = Busy::other_thread().await;
        tokio::spawn(async move { scene(busy).await }).await.expect("the scene ends")
    });
    runtime.shutdown_background();
    output
}

/// The other thread, held.
#[derive(Clone)]
pub struct Busy(Arc<AtomicBool>);

impl Busy {
    async fn other_thread() -> Self {
        let held = Arc::new(AtomicBool::new(true));
        let (holding, holds) = oneshot::channel();
        let hold = held.clone();
        tokio::spawn(async move {
            let _ = holding.send(());
            while hold.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        holds.await.expect("a thread is held");
        Self(held)
    }

    /// Let the other thread go, then hold the calling one until `goes_on`
    /// reads true, which it answers, or for as long as `SLOW`.
    pub fn hold_this_one(&self, goes_on: impl Fn() -> bool) -> bool {
        self.0.store(false, Ordering::SeqCst);
        let since = Instant::now();
        while !goes_on() {
            if since.elapsed() > SLOW {
                return false;
            }
            std::hint::spin_loop();
        }
        true
    }

    /// Queue on the calling thread a poll that does as
    /// [`hold_this_one`](Self::hold_this_one). Called during the loop's poll,
    /// or once the loop is queued there.
    pub fn slow_poll(&self, goes_on: impl Fn() -> bool + Send + 'static) -> JoinHandle<bool> {
        let busy = self.clone();
        tokio::spawn(async move { busy.hold_this_one(goes_on) })
    }
}
