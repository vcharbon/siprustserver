//! The payload of the evidence on a UAS's 2xx ladder (RFC 3261 §13.3.1.4).
//!
//! A newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The 2xx to an INVITE whose next copy did not leave inside the interval
/// §13.3.1.4 allows after the previous one, while no ACK or BYE had ended
/// the ladder.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `unrepeated_2xx_msg`, and it carries none of the required keys of any
/// other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoXxRungMissed {
    /// Index into the view's `msgs` of the 2xx's first copy.
    pub unrepeated_2xx_msg: usize,
    pub unrepeated_2xx_hop: usize,
    pub unrepeated_2xx_ts_us: u64,
    pub status: u16,
    /// The dialog the 2xx confirms: its To tag.
    pub to_tag: String,
    /// Copies sent on time, the first included.
    pub copies_on_time: u32,
    /// When the last on-time copy left, and the interval allowed after it.
    pub last_copy_ts_us: u64,
    pub interval_us: u64,
    /// When the next copy left, where one did.
    pub late_copy_ts_us: Option<u64>,
    /// When the ACK or BYE that ended the ladder came, where one did.
    pub ended_ts_us: Option<u64>,
}
