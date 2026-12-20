//! The payloads of the evidence on the subscriptions a dialog carries (RFC
//! 3515 §2.4.4, RFC 6665 §4.1.3, §4.2.2).
//!
//! Newtype variant payloads of the untagged [`Evidence`](super::Evidence),
//! each serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The 2xx that accepted a REFER opening a subscription, and no NOTIFY on
/// that subscription after it.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `unnotified_msg`, and it carries none of the required keys of any other
/// variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnnotifiedSubscription {
    /// Index into the view's `msgs` of the 2xx the emitter sent.
    pub unnotified_msg: usize,
    pub unnotified_hop: usize,
    pub unnotified_ts_us: u64,
    /// Index into the view's `msgs` of the REFER it accepted.
    pub refer_msg: usize,
    pub status: u16,
    /// How long the observation ran past the 2xx, microseconds.
    pub window_us: u64,
}

/// The NOTIFY a notifier sent on a subscription after the message that ended
/// it.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `after_end_msg`, and it carries none of the required keys of any other
/// variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyAfterEnd {
    /// Index into the view's `msgs` of the late NOTIFY.
    pub after_end_msg: usize,
    pub after_end_hop: usize,
    pub after_end_ts_us: u64,
    /// Index into the view's `msgs` of what ended the subscription: a NOTIFY
    /// stating `terminated`, or a final to one of its NOTIFYs.
    pub ended_msg: usize,
    /// That final's status, 0 where a NOTIFY ended it.
    pub ended_status: u16,
}

/// The NOTIFY naming no standing subscription of its taker, and the final the
/// taker answered it with.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `unsubscribed_msg`, and it carries none of the required keys of any other
/// variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyUnsubscribed {
    /// Index into the view's `msgs` of the NOTIFY the emitter took.
    pub unsubscribed_msg: usize,
    pub unsubscribed_hop: usize,
    pub unsubscribed_ts_us: u64,
    /// The final the emitter answered it with.
    pub answered_status: u16,
    /// Index into the view's `msgs` of what ended the subscription it names,
    /// where it names one: the non-2xx final to its request, the NOTIFY
    /// stating `terminated`, or an ending final.
    pub ended_msg: Option<usize>,
}
