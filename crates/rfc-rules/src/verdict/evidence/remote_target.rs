//! The payload of the evidence that weighs an in-dialog request's Request-URI
//! against the dialog's remote target.
//!
//! A newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The in-dialog request whose Request-URI is not the remote target its sender
/// held when it went.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `remote_target_msg`/`remote_target`, so no other payload deserializes into
/// it; and every other variant requires a key it has not (`uri_msg`,
/// `route_msg`, `wire_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTargetDiverged {
    /// Index into the view's `msgs` of the in-dialog request.
    pub remote_target_msg: usize,
    pub remote_target_hop: usize,
    pub remote_target_ts_us: u64,
    /// The request-line method, as the wire spelled it.
    pub method: String,
    /// The Request-URI the request carried, verbatim.
    pub request_uri: String,
    /// The remote target the sender held, verbatim as the Contact that fixed
    /// it spelled it.
    pub remote_target: String,
}
