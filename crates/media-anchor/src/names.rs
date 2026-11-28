//! The names an anchor gives its relay sessions: its instance token, given
//! at construction, then a counter, `<instance>#<n>`. A record holding a
//! session another instance granted, or one this instance granted before a
//! restart under another token, names none of this instance's sessions.
//!
//! The relay's id of session `n` is the instance's base, a 64-bit hash of its
//! token, plus `n`, wrapping: one instance's ids never repeat, and two
//! instances on one relay share an id only when their bases fall within the
//! count of sessions either granted, about `2 * sessions / 2^64` for a pair.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use media_relay_core::SessionId;

/// One anchor instance's session names.
#[derive(Debug)]
pub(crate) struct Names {
    instance: String,
    base: u64,
    next: AtomicU64,
}

impl Names {
    /// The names of the instance `instance`, none granted yet.
    pub(crate) fn new(instance: String) -> Self {
        let mut hasher = DefaultHasher::new();
        instance.hash(&mut hasher);
        Self { base: hasher.finish(), instance, next: AtomicU64::new(1) }
    }

    /// A session not granted before: its relay id and its name.
    pub(crate) fn grant(&self) -> (SessionId, String) {
        let n = self.next.fetch_add(1, Ordering::AcqRel);
        (self.relay_id(n), format!("{}#{n}", self.instance))
    }

    /// The relay session `name` stands for, where this instance granted it.
    pub(crate) fn granted(&self, name: &str) -> Option<SessionId> {
        let (instance, n) = name.rsplit_once('#')?;
        let n: u64 = n.parse().ok()?;
        let granted = instance == self.instance && n >= 1 && n < self.next.load(Ordering::Acquire);
        granted.then(|| self.relay_id(n))
    }

    /// The relay's id of session `n`: the instance's base plus `n`. Two
    /// instances on one relay draw ids apart by odds, not by guarantee: an id
    /// both draw names one relay session, which both then share, silently,
    /// since the relay keys a session on that `u64` alone.
    fn relay_id(&self, n: u64) -> SessionId {
        SessionId(self.base.wrapping_add(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_granted_once_and_read_back_only_by_its_instance() {
        let names = Names::new("node-a".to_string());
        let other = Names::new("node-b".to_string());
        let (id, name) = names.grant();
        assert_eq!(name, "node-a#1");
        assert_eq!(names.granted(&name), Some(id));
        assert_eq!(other.granted(&name), None, "another instance's session");
        assert_eq!(names.granted("node-a#2"), None, "a session not granted yet");
        assert_eq!(names.granted("node-a#0"), None);
        assert_eq!(names.granted("1"), None, "a bare counter names no session");
        let (next, name) = names.grant();
        assert_eq!(name, "node-a#2");
        assert_ne!(next, id, "one instance's ids never repeat");
    }

    #[test]
    fn two_instances_number_their_relay_sessions_apart() {
        let (a, b) = (Names::new("node-a".to_string()), Names::new("node-b".to_string()));
        assert_ne!(a.grant().0, b.grant().0);
    }
}
