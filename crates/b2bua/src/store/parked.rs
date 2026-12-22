//! The reclaimed calls this node holds resident but does not serve yet
//! (ADR-0055 §8): materialised and written while the node's own endpoint does
//! not read ready, with no timer armed and no transaction seeded, so nothing
//! of theirs leaves the node until they are armed.

use super::CallState;

/// Whether a parked call's caller repeated her INVITE, left unanswered,
/// meanwhile: she has heard no response to it (RFC 3261 §17.1.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerRepeats(pub bool);

impl CallState {
    /// Mark the resident `call_ref` parked: reclaimed, not yet armed.
    pub fn park(&self, call_ref: &str) {
        self.locked().parked.insert(call_ref.to_string(), CallerRepeats(false));
    }

    /// Note, while `call_ref` is parked, that its caller repeated her INVITE.
    pub fn note_caller_repeats(&self, call_ref: &str) {
        if let Some(repeats) = self.locked().parked.get_mut(call_ref) {
            *repeats = CallerRepeats(true);
        }
    }

    /// Clear `call_ref`'s parked mark and return what was noted beside it;
    /// `None` when it was not parked.
    pub fn unpark(&self, call_ref: &str) -> Option<CallerRepeats> {
        self.locked().parked.remove(call_ref)
    }

    /// Whether `call_ref` is parked.
    pub fn is_parked(&self, call_ref: &str) -> bool {
        self.locked().parked.contains_key(call_ref)
    }

    /// The parked callRefs, in no order.
    pub fn parked(&self) -> Vec<String> {
        self.locked().parked.keys().cloned().collect()
    }
}
