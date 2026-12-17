//! The early dialogs a UAS rang on its pending initial INVITE, and when it
//! last rang.

use std::collections::HashSet;

use tokio::time::Instant;

/// The distinct To-tags a UAS sent >100 provisionals under on its pending
/// initial INVITE (`""` = the transaction's default sticky tag), and the
/// instant it last sent one, a ring sent again ([`super::re_ring`]) included.
#[derive(Default)]
pub(super) struct EarlyProvisionals {
    tags: HashSet<String>,
    last_sent: Option<Instant>,
}

impl EarlyProvisionals {
    /// A >100 provisional sent now under `tag`.
    pub(super) fn sent(&mut self, tag: String) {
        self.tags.insert(tag);
        self.last_sent = Some(Instant::now());
    }

    /// A provisional sent again now under a tag already counted.
    pub(super) fn sent_again(&mut self) {
        self.last_sent = Some(Instant::now());
    }

    /// When the last provisional went, `None` before the first.
    pub(super) fn last_sent(&self) -> Option<Instant> {
        self.last_sent
    }

    /// Whether a provisional went under `tag`.
    pub(super) fn rang(&self, tag: &str) -> bool {
        self.tags.contains(tag)
    }

    /// How many distinct early dialogs were rung.
    pub(super) fn len(&self) -> usize {
        self.tags.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// A fresh initial INVITE: no dialog rung yet.
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}
