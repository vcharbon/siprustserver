//! The calls a SUT serves now, one read by its reference.

use crate::B2buaSut;

/// Whether `held`, a call's reference, is the one `sought` states: itself, or itself
/// with the mark of its caller where that caller is authenticated.
fn is_of(held: &str, sought: &str) -> bool {
    held.strip_prefix(sought).is_some_and(|mark| mark.is_empty() || mark.starts_with('|'))
}

impl B2buaSut {
    /// The reference under which this worker holds the call `sought` names, live or
    /// kept once terminated: `sought` itself, or with its authenticated caller's mark.
    /// `sought` where it holds none.
    pub fn held_ref(&self, sought: &str) -> String {
        let live = self.live.now().live_calls_probe()().unwrap_or_default();
        let ended = self.cdr.terminated_calls().unwrap_or_default();
        let mut held = live.into_iter().chain(ended).map(|call| call.call_ref);
        held.find(|held| is_of(held, sought)).unwrap_or_else(|| sought.to_string())
    }

    /// The live copy of `call_ref` this worker serves, if any (introspection:
    /// what its rules read at the next event).
    pub fn live_call(&self, call_ref: &str) -> Option<call::Call> {
        self.live.now().live_call(&self.held_ref(call_ref))
    }

    /// The store envelope of the live copy of `call_ref`, if any.
    pub fn live_topology(&self, call_ref: &str) -> Option<b2bua::store::CallTopology> {
        self.live.now().live_topology(&self.held_ref(call_ref))
    }
}

#[cfg(test)]
mod tests {
    use super::is_of;

    #[test]
    fn a_reference_is_found_with_its_callers_mark_and_no_other() {
        assert!(is_of("w0|id|tag", "w0|id|tag"));
        assert!(is_of("w0|id|tag|a1b2", "w0|id|tag"));
        assert!(!is_of("w0|id|tagged", "w0|id|tag"));
        assert!(!is_of("w0|id|tag", "w0|id|tag|a1b2"));
    }
}
