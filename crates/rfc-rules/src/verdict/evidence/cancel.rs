//! The payloads of the evidence on a CANCEL that names no INVITE its taker
//! has open the way RFC 3261 §9.1 matches one.
//!
//! Newtype variant payloads of the untagged [`Evidence`](super::Evidence),
//! each serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The CANCEL whose Request-URI is not its INVITE's.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `cancel_uri_msg`, so no other payload deserializes into it; and every
/// other variant requires a key it has not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelUriDiverged {
    /// Index into the view's `msgs` of the CANCEL the taker took.
    pub cancel_uri_msg: usize,
    pub cancel_uri_hop: usize,
    pub cancel_uri_ts_us: u64,
    pub cancel_uri: String,
    /// The Request-URI of the branch-matched INVITE.
    pub invite_uri: String,
}

/// The CANCEL whose top Via branch matches no INVITE its taker has open.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `cancel_branch_msg`, so no other payload deserializes into it; and every
/// other variant requires a key it has not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelBranchUnmatched {
    /// Index into the view's `msgs` of the CANCEL the taker took.
    pub cancel_branch_msg: usize,
    pub cancel_branch_hop: usize,
    pub cancel_branch_ts_us: u64,
    pub cancel_branch: String,
    /// The branches of the INVITEs the taker had open, never empty on a hit
    /// — with none, nothing can say the CANCEL is orphaned.
    pub invite_branches: Vec<String>,
}
