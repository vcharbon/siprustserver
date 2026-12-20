//! The payloads of the evidence on UPDATE exchanges (RFC 3311 §5) and on the
//! refusal a request draws while one of the UAS's is pending (RFC 3261
//! §14.1, §21.4.27).
//!
//! Each is a newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The UPDATE carrying an offer that a UA sent in an early dialog before the
/// initial INVITE's offer/answer had completed there through a reliable
/// provisional (RFC 3311 §5.1).
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `early_offer_msg`, and it carries none of the required keys of any other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EarlyOfferUnready {
    /// Index into the view's `msgs` of the UPDATE the emitter sent.
    pub early_offer_msg: usize,
    pub early_offer_hop: usize,
    pub early_offer_ts_us: u64,
    /// Index into the view's `msgs` of the initial INVITE of the dialog.
    pub initial_invite_msg: usize,
    /// The emitter's side of that INVITE: `caller` or `callee`.
    pub role: String,
    /// What §5.1 still waited for when the UPDATE left.
    pub missing: String,
}

/// The final a UAS sent to an UPDATE carrying an offer, where RFC 3311 §5.2
/// demands another: 500 to an UPDATE over its final still owed to a previous
/// one, or over an offer it took and has not answered; 491 over an offer of
/// its own still unanswered.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `offer_update_msg`/`owed_status`, and it carries none of the required keys
/// of any other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRefusalOwed {
    /// Index into the view's `msgs` of the final the emitter sent.
    pub update_final_msg: usize,
    pub update_final_hop: usize,
    pub update_final_ts_us: u64,
    pub answered_status: u16,
    /// The status §5.2 demands there.
    pub owed_status: u16,
    /// Index into the view's `msgs` of the UPDATE the final answers.
    pub offer_update_msg: usize,
    /// Index into the view's `msgs` of what was pending when it arrived: the
    /// previous UPDATE, or the offer.
    pub pending_at_update_msg: usize,
}

/// The 491 a UAS sent to an UPDATE that carried no body while no request of
/// its own was pending on that dialog (RFC 3261 §21.4.27, RFC 3311 §5.2).
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `pendingless_491_msg`, and it carries none of the required keys of any
/// other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendinglessRefusal {
    /// Index into the view's `msgs` of the 491 the emitter sent.
    pub pendingless_491_msg: usize,
    pub pendingless_491_hop: usize,
    pub pendingless_491_ts_us: u64,
    /// Index into the view's `msgs` of the bodyless UPDATE it answers.
    pub bodyless_update_msg: usize,
}

/// The retry a UAC that owns the dialog's Call-ID sent less than 2.1 s after
/// a 491 to its re-INVITE or UPDATE reached it (RFC 3261 §14.1, RFC 3311
/// §5.3).
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `early_retry_msg`, and it carries none of the required keys of any other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryInsideBackoff {
    /// Index into the view's `msgs` of the retry the emitter sent.
    pub early_retry_msg: usize,
    pub early_retry_hop: usize,
    pub early_retry_ts_us: u64,
    /// Index into the view's `msgs` of the 491 it took.
    pub refusal_491_msg: usize,
    /// Observation-time distance from the 491 to the retry, microseconds.
    pub gap_us: u64,
    /// The least distance the owner's timer draws, microseconds.
    pub floor_us: u64,
}
