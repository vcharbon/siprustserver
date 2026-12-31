//! Writes a test cuts: a panic at a chosen step of any, and the states two of
//! them leave.

use std::cell::Cell;

use super::Inner;
use crate::store::CallState;

thread_local! {
    /// The steps this thread's writes still take before one is cut.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Cut the write of this thread that takes its step `n`, the first being 0;
/// `None` cuts none.
pub(super) fn at(n: Option<usize>) {
    LEFT.set(n);
}

pub(super) fn step() {
    let left = LEFT.take();
    assert_ne!(left, Some(0), "expected: a write cut by the test");
    LEFT.set(left.map(|n| n - 1));
}

impl Inner {
    /// A write on `call_ref` that removes what `f` does, and no more.
    fn cut<R>(&mut self, call_ref: &str, f: impl FnOnce(&mut Self) -> Option<R>) {
        self.state(call_ref);
        assert!(f(self).is_some(), "nothing of {call_ref} to cut");
    }
}

impl CallState {
    /// The state an insert a panic cut before its stamp leaves: `call_ref`'s
    /// stamp gone.
    pub(crate) fn cut_stamp(&self, call_ref: &str) {
        self.locked().cut(call_ref, |inner| inner.tables.touched.remove(call_ref));
    }

    /// The state a removal a panic cut after its first write leaves:
    /// `call_ref` gone from the call map alone.
    pub(crate) fn cut_call(&self, call_ref: &str) {
        self.locked().cut(call_ref, |inner| inner.tables.calls.remove(call_ref));
    }
}
