//! The sessions a port granted and has not released, so an opening of one
//! again is not a second grant: at most a bound of them, the oldest granted
//! forgotten past it.

use std::collections::BTreeMap;

/// The sessions granted and not released, by name and by age.
pub(crate) struct Grants {
    names: BTreeMap<String, u64>,
    by_age: BTreeMap<u64, String>,
    granted: u64,
    max: usize,
}

impl Grants {
    /// No session granted, at most `max` remembered, at least one.
    pub(crate) fn new(max: usize) -> Self {
        Self { names: BTreeMap::new(), by_age: BTreeMap::new(), granted: 0, max: max.max(1) }
    }

    /// Whether `session`'s grant is a new one: it was not remembered, and is
    /// from now on.
    pub(crate) fn grant(&mut self, session: &str) -> bool {
        if self.names.contains_key(session) {
            return false;
        }
        if self.names.len() >= self.max {
            if let Some((_, oldest)) = self.by_age.pop_first() {
                self.names.remove(&oldest);
            }
        }
        self.granted = self.granted.wrapping_add(1);
        self.names.insert(session.to_owned(), self.granted);
        self.by_age.insert(self.granted, session.to_owned());
        true
    }

    /// `session` is released: an opening of it after is a new grant.
    pub(crate) fn release(&mut self, session: &str) {
        if let Some(age) = self.names.remove(session) {
            self.by_age.remove(&age);
        }
    }
}
