//! The names an anchor gives its relay sessions: its instance token, given
//! at construction, then a counter, `<instance>#<n>`. A record holding a
//! session another instance granted, or one this instance granted before a
//! restart under another token, names none of this instance's sessions.

use std::sync::atomic::{AtomicU64, Ordering};

use media_relay_core::SessionId;

/// One anchor instance's session names.
#[derive(Debug)]
pub(crate) struct Names {
    instance: String,
    next: AtomicU64,
}

impl Names {
    /// The names of the instance `instance`, none granted yet.
    pub(crate) fn new(instance: String) -> Self {
        Self { instance, next: AtomicU64::new(1) }
    }

    /// A session not granted before: its relay id and its name.
    pub(crate) fn grant(&self) -> (SessionId, String) {
        let n = self.next.fetch_add(1, Ordering::AcqRel);
        (SessionId(n), format!("{}#{n}", self.instance))
    }

    /// The relay session `name` stands for, where this instance granted it.
    pub(crate) fn granted(&self, name: &str) -> Option<SessionId> {
        let (instance, n) = name.rsplit_once('#')?;
        let n: u64 = n.parse().ok()?;
        let granted = instance == self.instance && n >= 1 && n < self.next.load(Ordering::Acquire);
        granted.then_some(SessionId(n))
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
        assert_eq!((id, name.as_str()), (SessionId(1), "node-a#1"));
        assert_eq!(names.granted(&name), Some(SessionId(1)));
        assert_eq!(other.granted(&name), None, "another instance's session");
        assert_eq!(names.granted("node-a#2"), None, "a session not granted yet");
        assert_eq!(names.granted("node-a#0"), None);
        assert_eq!(names.granted("1"), None, "a bare counter names no session");
        assert_eq!(names.grant().1, "node-a#2");
    }
}
