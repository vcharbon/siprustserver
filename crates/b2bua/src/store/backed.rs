//! The calls this node is primary of, by the backup that backs them.

use super::CallState;

/// One slice of a walk over the calls a backup backs.
#[derive(Debug, Default)]
pub(crate) struct Backed {
    pub(crate) calls: Vec<String>,
    /// The last call looked at, which the next slice starts past; `None` once
    /// the walk is over.
    pub(crate) last: Option<String>,
}

impl CallState {
    /// The resident calls `self_ordinal` is primary of among the next `most`
    /// that `peer` backs past `after`; takeover copies are not among them. The
    /// map is locked for the slice alone.
    pub(crate) fn backed_past(
        &self,
        self_ordinal: &str,
        peer: &str,
        after: Option<&str>,
        most: usize,
    ) -> Backed {
        let inner = self.locked();
        let mut slice = Backed::default();
        for (call_ref, topology) in inner.topologies.backed_past(peer, after, most) {
            slice.last = Some(call_ref.clone());
            if topology.pri == self_ordinal && !inner.takeover.contains(call_ref) {
                slice.calls.push(call_ref.clone());
            }
        }
        slice
    }
}
