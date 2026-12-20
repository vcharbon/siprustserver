//! The payloads of the evidence on INFO and its packages (RFC 6086).
//!
//! Newtype variant payloads of the untagged [`Evidence`](super::Evidence),
//! each serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The INFO naming a package its taker's stated `Recv-Info` does not list,
/// and the final the taker answered it with.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `unlisted_msg`, and it carries none of the required keys of any other
/// variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoPackageUnlisted {
    /// Index into the view's `msgs` of the INFO the emitter took.
    pub unlisted_msg: usize,
    pub unlisted_hop: usize,
    pub unlisted_ts_us: u64,
    /// The package the INFO named.
    pub package: String,
    /// Index into the view's `msgs` of the message whose `Recv-Info` stated
    /// the emitter's set.
    pub stated_msg: usize,
    /// The final the emitter answered the INFO with.
    pub answered_status: u16,
}
