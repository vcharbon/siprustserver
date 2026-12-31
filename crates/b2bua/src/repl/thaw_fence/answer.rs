//! A backup's answer to a catch-up, a slice of its calls at a time: the router
//! forgets the rechecks of calls that left ([`ThawFence::forget_gone`]), marks
//! each call the backup backs ([`ThawFence::recheck_backed`]), and only then
//! lets go what the catch-up held ([`ThawFence::answered`]).

use std::ops::Bound;

use super::ThawFence;
use crate::store::Backed;

impl ThawFence {
    /// Whether the catch-up `asked` of `peer` still waits for its answer.
    fn awaits(&self, peer: &str, asked: u64) -> bool {
        self.0.state.borrow().peers.get(peer).is_some_and(|e| asked > e.answered)
    }

    /// Forget the rechecks of calls that left, among the next `most` past
    /// `after`: the last one looked at, `None` past them all.
    pub(crate) fn forget_gone(&self, after: Option<&str>, most: usize) -> Option<String> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let looked: Vec<String> = {
            let state = self.0.state.borrow();
            let next = state.rechecked.range::<str, _>((from, Bound::Unbounded));
            next.take(most).map(|(call_ref, _)| call_ref.clone()).collect()
        };
        let gone = |call_ref: &&String| self.0.calls.topology(call_ref).is_none();
        let gone: Vec<&String> = looked.iter().filter(gone).collect();
        self.0.state.send_if_modified(|s| {
            for call_ref in gone {
                s.rechecked.remove(call_ref);
            }
            false
        });
        looked.last().cloned()
    }

    /// The next `most` calls `peer` backs past `after`, each rechecked from now
    /// while the catch-up `asked` waits for its answer.
    pub(crate) fn recheck_backed(
        &self,
        (peer, asked): (&str, u64),
        after: Option<&str>,
        most: usize,
    ) -> Backed {
        let backed = self.0.calls.backed_past(&self.0.self_ordinal, peer, after, most);
        if self.awaits(peer, asked) {
            self.0.state.send_if_modified(|s| {
                s.rechecked.extend(backed.calls.iter().map(|call_ref| (call_ref.clone(), None)));
                false
            });
        }
        backed
    }

    /// Every call `peer` backs is marked since it answered the catch-up
    /// `asked`: what that one held proceeds.
    pub(crate) fn answered(&self, peer: &str, asked: u64) {
        self.0.state.send_if_modified(|s| match s.peers.get_mut(peer) {
            Some(entry) if asked > entry.answered => {
                entry.answered = asked;
                true
            }
            _ => false,
        });
    }

    /// The whole of `peer`'s answer to the catch-up `asked` at once.
    #[cfg(test)]
    pub(crate) fn caught_up(&self, peer: &str, asked: u64) {
        let mut after = None;
        while let Some(last) = self.forget_gone(after.as_deref(), 16) {
            after = Some(last);
        }
        let mut after = None;
        while let Some(last) = self.recheck_backed((peer, asked), after.as_deref(), 16).last {
            after = Some(last);
        }
        self.answered(peer, asked);
    }
}
