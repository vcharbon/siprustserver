//! The store envelope a resident call keeps beside it (ADR-0055 §7, §11):
//! written as the call enters the map and by a meeting, read by the shell.

use std::sync::Arc;

use super::{CallState, CallTopology, Envelope, Enveloped, LockHeld};

impl CallState {
    /// [`create`](Self::create) `call`, placed under the worker pair its
    /// caller's INVITE cookie names, as the router places a new call.
    #[cfg(any(test, feature = "testkit"))]
    pub fn create_placed(&self, call: call::Call) -> String {
        let topology = crate::router::topology_cookie::placement(&call);
        self.create(call, topology)
    }

    /// The store envelope of the resident call `call_ref`; `None` when no call
    /// is resident or it was placed under no worker pair.
    pub fn topology(&self, call_ref: &str) -> Option<CallTopology> {
        self.locked().topologies.get(call_ref).cloned()
    }

    /// The resident call `call_ref` in its envelope (clone), if present.
    pub fn peek_enveloped(&self, call_ref: &str) -> Option<Enveloped> {
        let (call, topology) = {
            let inner = self.locked();
            (inner.calls.get(call_ref).cloned()?, inner.topologies.get(call_ref).cloned())
        };
        Some(Enveloped::new(Arc::unwrap_or_clone(call), topology))
    }

    /// Replace the in-memory call and its envelope with `copy`, a meeting's
    /// outcome: the replace-only rule of [`update_quiet`](Self::update_quiet),
    /// the envelope written as `copy` holds it.
    pub(crate) fn update_enveloped(&self, _held: &impl LockHeld, copy: Enveloped) {
        let keys = call::call_index_keys(&copy.call);
        let call = Arc::new(copy.call);
        let mut inner = self.locked();
        let replaced = inner.replace(&call, keys, Envelope::Written(copy.topology));
        self.publish_uncounted(&inner);
        drop(inner);
        drop(replaced);
    }
}
