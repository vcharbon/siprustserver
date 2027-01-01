//! Where a media owner's state is and where its tasks run. The state is in a
//! thread-local of the one thread that polls the owner's tasks, so a task
//! reaches it by the owner's number, with no lock; the tasks themselves hold
//! nothing of it, and run alike on a runtime of the relay's own and on the
//! caller's.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};

use poll_watchdog::runtime::THREAD_STACK_BYTES;
use poll_watchdog::Watchdog;
use tokio::runtime::{Builder, Handle, Runtime, RuntimeFlavor};
use tokio::task::JoinHandle;

use crate::owner::Owner;

thread_local! {
    static OWNERS: RefCell<BTreeMap<u64, Owner>> = const { RefCell::new(BTreeMap::new()) };
}

/// The number of an owner, unique in the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnerKey(u64);

impl OwnerKey {
    pub(crate) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// `step` on the owner's state; `None` when the owner is gone, or this is
    /// not the thread it is on. A step reaches no other owner.
    pub(crate) fn with<T>(self, step: impl FnOnce(&mut Owner) -> T) -> Option<T> {
        let on = |owners: &RefCell<BTreeMap<u64, Owner>>| {
            owners.try_borrow_mut().ok()?.get_mut(&self.0).map(step)
        };
        OWNERS.try_with(on).ok().flatten()
    }

    /// Put `owner` on this thread, until the answer drops.
    pub(crate) fn hold(self, owner: Owner) -> Holding {
        let _ = OWNERS.try_with(|owners| Some(owners.try_borrow_mut().ok()?.insert(self.0, owner)));
        Holding(self)
    }
}

/// An owner on its thread.
pub(crate) struct Holding(OwnerKey);

impl Drop for Holding {
    fn drop(&mut self) {
        let owner = OWNERS.try_with(|owners| owners.try_borrow_mut().ok()?.remove(&self.0 .0)).ok();
        drop(owner);
    }
}

/// Run `owner`, an owner's own task: on the calling runtime when it is of one
/// thread, whose clock the owner then follows, else on a thread and a
/// current-thread runtime of its own, which end with it. Answers where the
/// tasks of its ports run.
pub(crate) fn start(owner: impl Future<Output = ()> + Send + 'static) -> io::Result<Handle> {
    let caller = Handle::current();
    if caller.runtime_flavor() == RuntimeFlavor::CurrentThread {
        caller.spawn(owner);
        return Ok(caller);
    }
    let runtime = own_runtime()?;
    let handle = runtime.handle().clone();
    let task = runtime.spawn(owner);
    on_a_thread(runtime, task).map(|()| handle)
}

/// A current-thread runtime whose polls the process's watchdog reads.
fn own_runtime() -> io::Result<Runtime> {
    let mut builder = Builder::new_current_thread();
    Watchdog::process().install(builder.enable_all());
    builder.build()
}

/// Serve `runtime` on a thread of its own until `task` ends. Without the
/// thread, `task` ends unpolled.
fn on_a_thread(runtime: Runtime, task: JoinHandle<()>) -> io::Result<()> {
    let (give, given) = std::sync::mpsc::channel::<(Runtime, JoinHandle<()>)>();
    let serve = move || {
        if let Ok((runtime, task)) = given.recv() {
            let _ = runtime.block_on(task);
        }
    };
    let thread = std::thread::Builder::new().name("media-owner".into());
    match thread.stack_size(THREAD_STACK_BYTES).spawn(serve) {
        Ok(_) => {
            let _ = give.send((runtime, task));
            Ok(())
        }
        Err(refused) => {
            runtime.shutdown_background();
            Err(refused)
        }
    }
}

/// `task`, polled by the caller inside `runtime`: what it makes, a socket, a
/// timer or a task, is that runtime's.
pub(crate) async fn inside<F: Future>(runtime: &Handle, task: F) -> F::Output {
    let mut task = pin!(task);
    poll_fn(|cx| {
        let _inside = runtime.enter();
        task.as_mut().poll(cx)
    })
    .await
}
