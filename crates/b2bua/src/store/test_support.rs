//! Test hooks into the call map's lock, for the tests of what other locks
//! a caller holds while it waits on this one, and into a call's.

use super::{CallState, TurnGuard};

impl CallState {
    /// Run `f` while holding the call map's lock.
    pub(crate) fn holding_call_map<R>(&self, f: impl FnOnce() -> R) -> R {
        let _inner = self.locked();
        f()
    }

    /// `call_ref`'s lock, which no task holds.
    pub(crate) fn held(&self, call_ref: &str) -> TurnGuard {
        self.try_lock(call_ref).expect("the call's lock is free").of_its_own_task()
    }
}
