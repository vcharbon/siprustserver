//! The payloads of the evidence on CANCEL (RFC 3261 §9): one sent after its
//! final, and one that names no INVITE its taker has open the way §9.1
//! matches one.
//!
//! Each is a newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The CANCEL sent for a transaction the emitter had already taken — and
/// ACKed — a final response on.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `since_final_us`, and it carries none of the required keys of any other
/// variant (`since_invite_us`, `invite_cseqs`, `to_tag` and `status`
/// included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LateCancel {
    /// Index into the view's `msgs` of the CANCEL the emitter sent.
    pub cancel_msg: usize,
    pub cancel_hop: usize,
    pub cancel_ts_us: u64,
    /// Index into the view's `msgs` of the INVITE the CANCEL names — the
    /// emitter's LAST one ahead of it, since a serial hunt reuses the CSeq
    /// number for each fresh attempt.
    pub invite_msg: usize,
    pub invite_hop: usize,
    pub invite_ts_us: u64,
    /// Index into the view's `msgs` of the first final the emitter TOOK for
    /// that INVITE — where the transaction stopped being cancellable.
    pub final_msg: usize,
    pub final_hop: usize,
    pub final_ts_us: u64,
    pub final_status: u16,
    /// Index into the view's `msgs` of the emitter's own ACK for that final
    /// (§17.1.1.3) — the proof it had processed the final rather than
    /// crossed it in flight.
    pub ack_msg: usize,
    pub ack_hop: usize,
    pub ack_ts_us: u64,
    /// Observation-time distance from that final to the CANCEL,
    /// microseconds.
    pub since_final_us: u64,
}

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
