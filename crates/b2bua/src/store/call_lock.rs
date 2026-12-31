//! The per-call serialization lock (ADR-0010 X2), the second FIFO layer over
//! the dispatcher: one mutex per `callRef` while any task holds it or waits on
//! it, its map entry removed by the last guard of a call that is not resident.

use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::OwnedMutexGuard;

use super::{poison, CallState, Inner};
use crate::dispatch::Fenced;
use crate::loop_waits;

/// A call's lock entry: its mutex, and whether a guard dropping it must check
/// whether the entry goes.
///
/// `retire` holds whenever the entry exists while its call is not resident:
/// it is set under the map lock by a [`CallState::lock`] that finds the call
/// absent and by `drop_local`, each time by a task that owns a guard and so
/// checks at its own drop, and cleared by the residency inserts and by a
/// guard that finds the call resident. The flag has its own allocation, so a
/// guard reads it after letting its entry go.
pub(super) struct LockEntry {
    mutex: Arc<tokio::sync::Mutex<()>>,
    retire: Arc<AtomicBool>,
}

impl LockEntry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mutex: Arc::new(tokio::sync::Mutex::new(())),
            retire: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Mark the entry for its last guard to remove. The fence pairs with a
    /// guard's on its fast path: the guard sees the mark, or the marker's
    /// later count sees the guard's entry gone.
    pub(super) fn retire(&self) {
        self.retire.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// The call is resident again: its entry stays.
    pub(super) fn keep(&self) {
        self.retire.store(false, Ordering::SeqCst);
    }
}

/// A holder of, or a waiter on, one call's lock.
///
/// Every holder and every waiter owns one `Arc` of the entry, cloned only under
/// the map lock. A guard of a retired entry lets its `Arc` go under the map
/// lock, and removes the entry when the map's is then the only one: no task
/// holds or waits on that mutex. A later `lock` makes a fresh one, so at most
/// one mutex per `callRef` has a holder or a waiter, and the last guard of a
/// call not resident leaves no entry.
///
/// **Lock order:** a guard of a retired entry takes the map lock as it drops, so
/// no guard is dropped while any std lock is held.
struct EntryGuard {
    inner: Arc<Mutex<Inner>>,
    call_ref: String,
    entry: Option<Arc<LockEntry>>,
    retire: Arc<AtomicBool>,
    held: Option<OwnedMutexGuard<()>>,
}

impl Drop for EntryGuard {
    fn drop(&mut self) {
        drop(self.held.take());
        if !self.retire.load(Ordering::SeqCst) {
            // Not retired: the entry goes first, then the mark is read again
            // past the fence `LockEntry::retire` pairs with.
            drop(self.entry.take());
            fence(Ordering::SeqCst);
            if !self.retire.load(Ordering::SeqCst) {
                return;
            }
        }
        let mut inner = poison::locked(&self.inner, poison::CALL_STORE);
        drop(self.entry.take());
        let resident = inner.calls.contains_key(&self.call_ref);
        let Some(entry) = inner.locks.get(&self.call_ref) else { return };
        if !Arc::ptr_eq(&entry.retire, &self.retire) {
            return;
        }
        if resident {
            entry.keep();
        } else if Arc::strong_count(entry) == 1 {
            inner.locks.remove(&self.call_ref);
            super::shrink_idle(&mut inner.locks);
        }
    }
}

/// One call's lock, held by a turn of the call or by a task of its own: what
/// lands the call's record, discharges it, drains its outbox or releases it
/// takes this guard and reads the call off it. The router loop and a sweep
/// hold none: they never wait for a lock, and a [`TriedGuard`] is not one.
///
/// ```
/// # use b2bua::{router::{commit_turn, RouterCtx}, store::CallState, HandlerResult};
/// # use std::sync::Arc;
/// async fn a_turn(ctx: &Arc<RouterCtx>, call_ref: &str, result: HandlerResult) {
///     let guard = ctx.state.lock(call_ref).await;
///     commit_turn(ctx, &guard, result, 0, &"a turn", None, None).await;
/// }
/// async fn a_discharge(state: &CallState, call_ref: &str) {
///     let guard = state.lock(call_ref).await;
///     state.log_delete(&guard);
/// }
/// fn a_pass_that_never_waits(state: &CallState, call_ref: &str) -> bool {
///     state.try_lock(call_ref).is_some()
/// }
/// ```
///
/// A commit on the router loop, under the lock it took free:
///
/// ```compile_fail,E0308
/// # use b2bua::{router::{commit_turn, RouterCtx}, HandlerResult};
/// # use std::sync::Arc;
/// async fn on_the_loop(ctx: &Arc<RouterCtx>, call_ref: &str, result: HandlerResult) {
///     let Some(guard) = ctx.state.try_lock(call_ref) else { return };
///     commit_turn(ctx, &guard, result, 0, &"a turn", None, None).await;
/// }
/// ```
///
/// A discharge in a sweep, which holds the call's name alone:
///
/// ```compile_fail,E0308
/// # use b2bua::store::CallState;
/// async fn in_a_sweep(state: &CallState, call_refs: &[String]) {
///     for call_ref in call_refs {
///         state.log_delete(call_ref);
///     }
/// }
/// ```
pub struct TurnGuard(EntryGuard);

impl TurnGuard {
    /// The call whose lock this is.
    pub fn call_ref(&self) -> &str {
        &self.0.call_ref
    }
}

/// One call's lock, taken because it was free ([`CallState::try_lock`]): under
/// it a store write that waits on nothing, never a commit nor a discharge.
pub struct TriedGuard(EntryGuard);

impl TriedGuard {
    /// This lock as a turn's, for a task of its own beside a sweep, which may
    /// wait for its call. A debug build notes one made on the router loop
    /// ([`loop_waits`]).
    pub(crate) fn of_its_own_task(self) -> TurnGuard {
        loop_waits::entered(loop_waits::CALL_LOCK, &self.0.call_ref);
        TurnGuard(self.0)
    }
}

/// One call's lock held, a turn's ([`TurnGuard`]) or tried ([`TriedGuard`]):
/// what a write of the call's record that waits on nothing takes.
pub(crate) trait LockHeld {}

impl LockHeld for TurnGuard {}

impl LockHeld for TriedGuard {}

impl Inner {
    /// The call `call_ref` leaves the live map: its lock entry goes now when no
    /// task holds or waits on it, else with the last guard.
    pub(super) fn retire_lock(&mut self, call_ref: &str) {
        let Some(entry) = self.locks.get(call_ref) else { return };
        entry.retire();
        if Arc::strong_count(entry) == 1 {
            self.locks.remove(call_ref);
        }
    }

    /// The call `call_ref` entered the live map under its lock: the entry stays.
    pub(super) fn keep_lock(&self, call_ref: &str) {
        if let Some(entry) = self.locks.get(call_ref) {
            entry.keep();
        }
    }
}

impl CallState {
    /// Acquire `call_ref`'s lock, held across a handler run.
    pub async fn lock(&self, call_ref: &str) -> TurnGuard {
        loop_waits::entered(loop_waits::CALL_LOCK, call_ref);
        let (mut guard, mutex) = self.lock_entry(call_ref);
        guard.held = Some(mutex.lock_owned().await);
        TurnGuard(guard)
    }

    /// `call_ref`'s lock when no task holds or waits on it, never waiting.
    pub fn try_lock(&self, call_ref: &str) -> Option<TriedGuard> {
        let (mut guard, mutex) = self.lock_entry(call_ref);
        guard.held = Some(mutex.try_lock_owned().ok()?);
        Some(TriedGuard(guard))
    }

    /// The guard of the discharge of `call_ref`, the call a stuck turn holds:
    /// that turn keeps the mutex as long as its poll is stuck, and lands
    /// nothing after, its body `_fenced` off, so this guard holds the entry
    /// alone (ADR-0057 §6).
    pub(crate) fn in_place_of_the_stuck_turn(&self, call_ref: &str, _fenced: &Fenced) -> TurnGuard {
        TurnGuard(self.lock_entry(call_ref).0)
    }

    /// A guard on `call_ref`'s entry, holding nothing yet, and the entry's
    /// mutex. Built once the map lock is released: a guard dropped under it
    /// would take it again.
    fn lock_entry(&self, call_ref: &str) -> (EntryGuard, Arc<tokio::sync::Mutex<()>>) {
        let entry = {
            let mut inner = self.locked();
            let resident = inner.calls.contains_key(call_ref);
            let entry = inner.locks.entry(call_ref.to_string()).or_insert_with(LockEntry::new);
            if !resident {
                entry.retire();
            }
            entry.clone()
        };
        let (mutex, retire) = (entry.mutex.clone(), entry.retire.clone());
        let call_ref = call_ref.to_string();
        let guard = EntryGuard {
            inner: self.inner.clone(),
            call_ref,
            entry: Some(entry),
            retire,
            held: None,
        };
        (guard, mutex)
    }

    /// The number of live per-call lock entries. Tracks
    /// [`active_count`](Self::active_count) plus the calls a task holds or
    /// waits on the lock of while not resident; a residue after teardown is a
    /// lock leak (the `b2bua_store_locks` − `b2bua_store_calls` gap).
    pub fn lock_count(&self) -> usize {
        self.locked().locks.len()
    }
}
