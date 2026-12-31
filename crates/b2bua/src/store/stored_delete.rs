//! The delete of a call from the body that holds it, resident here or not.

use super::envelope::Enveloped;
use super::{CallState, TurnGuard};

impl CallState {
    /// Write the delete of the call `stored` holds, as
    /// [`log_delete`](Self::log_delete) writes a resident one's: at its place
    /// in the store, for the backup its topology names, stating whether its
    /// caller was answered and which call it removes.
    pub fn log_delete_of(&self, _guard: &TurnGuard, stored: &Enveloped) {
        let Some(repl) = self.repl.as_ref() else { return };
        let call = &stored.call;
        let bak = stored.topology.as_ref().map(|t| t.bak.clone());
        let bak = bak.filter(|bak| !bak.is_empty() && !repl.unbacked(&call.call_ref));
        let (role, primary, mut opts) = self.target_backed_by(&call.call_ref, bak);
        opts.incarnation = Some(call.incarnation().to_string());
        let (keys, answered) = (call::call_index_keys(call), call::helpers::caller_answered(call));
        let _ = repl.write_delete(role, &primary, &call.call_ref, &keys, answered, &opts);
    }
}
