//! The payload of the evidence on an in-dialog request its taker served on a
//! dialog it never confirmed (RFC 3261 §12.2.2).
//!
//! A newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The in-dialog request that named a dialog its taker never confirmed.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `unknown_dialog_msg`/`answered_status`, and it carries none of the
/// required keys of any other variant (`uri_msg`, `reuse_msg`, `skip_msg`,
/// `ack_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnknownDialogRequest {
    /// Index into the view's `msgs` of the request the emitter took.
    pub unknown_dialog_msg: usize,
    pub unknown_dialog_hop: usize,
    pub unknown_dialog_ts_us: u64,
    /// The request-line method, as the wire spelled it.
    pub method: String,
    /// The dialog the request named: `from_tag` is the PEER's half — the
    /// one the taker never minted and cannot match — and `to_tag` the
    /// taker's own.
    pub from_tag: String,
    pub to_tag: String,
    /// The final the taker answered with, or 0 where it answered none —
    /// §12.2.2 owes 481, and anything else (silence included) is the miss.
    pub answered_status: u16,
    /// Index into the view's `msgs` of the sender's own CANCEL that ended
    /// the early dialog this request names, where the request is the
    /// sender's first BYE on it after that INVITE's non-2xx final and the
    /// taker issued its To tag on a 101-199; `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_cancel_msg: Option<usize>,
}
