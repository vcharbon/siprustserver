//! A target refresh a dialog's peer sent that this stack has not answered
//! yet ([`PendingTarget`]): a re-INVITE or an UPDATE (RFC 3261 §12.2.2, RFC
//! 3311 §5.1). The reliable provisional or 2xx this stack sends to it makes
//! its Contact the dialog's remote target; an error final leaves the target
//! where it was (RFC 6141 §4.6). Each refresh settled, and each the stack's
//! own refresh moves on its answer (§4.7), is one more
//! [`Dialog::target_revision`].

use serde::{Deserialize, Serialize};

use super::dialog::Dialog;

/// The pending refreshes one dialog keeps (ADR-0057 §10): a peer has at most
/// one re-INVITE and one UPDATE awaiting this stack's final (RFC 3261 §14.2,
/// RFC 3311 §5.2); the rest is room for those a refusal it never saw left.
pub const PENDING_TARGETS_PER_DIALOG: usize = 4;

/// A target refresh the dialog's peer sent, by its CSeq number and method,
/// and the URI of the Contact it carried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTarget {
    pub cseq: i64,
    pub method: String,
    pub uri: String,
}

impl PendingTarget {
    /// Whether the refresh is the request `method` numbered `cseq`.
    fn is(&self, cseq: i64, method: &str) -> bool {
        self.cseq == cseq && self.method.eq_ignore_ascii_case(method)
    }
}

impl Dialog {
    /// Note the target refresh `method` numbered `cseq` the peer sent on the
    /// dialog, its Contact naming `uri`. A copy of a request noted replaces
    /// it; past [`PENDING_TARGETS_PER_DIALOG`] the oldest goes.
    pub fn note_refresh(&mut self, cseq: i64, method: &str, uri: String) {
        self.pending_targets.retain(|p| !p.is(cseq, method));
        let oldest_kept =
            self.pending_targets.len().saturating_sub(PENDING_TARGETS_PER_DIALOG.saturating_sub(1));
        let kept = std::mem::take(&mut self.pending_targets).into_iter().skip(oldest_kept);
        self.pending_targets = kept.collect();
        self.pending_targets.push(PendingTarget { cseq, method: method.to_string(), uri });
    }

    /// Settle the refresh `method` numbered `cseq` by a response this stack
    /// sends to it: `moves`, a reliable provisional or a 2xx, makes its
    /// Contact the remote target; an error final drops it unapplied. Either
    /// is one revision more. Nothing for a request the dialog holds no
    /// refresh of.
    pub fn settle_refresh(&mut self, cseq: i64, method: &str, moves: bool) {
        let Some(uri) = self.pending_targets.iter().find(|p| p.is(cseq, method)).map(|p| &p.uri)
        else {
            return;
        };
        if moves {
            self.remote_target = uri.clone();
        }
        self.pending_targets.retain(|p| !p.is(cseq, method));
        self.target_revision = self.target_revision.saturating_add(1);
    }

    /// Make `uri` the remote target: the Contact of the reliable provisional
    /// or 2xx this stack took to a target refresh it sent (RFC 3261
    /// §12.2.1.2, RFC 6141 §4.7). One revision more.
    pub fn take_target(&mut self, uri: String) {
        self.remote_target = uri;
        self.target_revision = self.target_revision.saturating_add(1);
    }
}
