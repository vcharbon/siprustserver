//! The payloads of the evidence that compares stream tables: an answer against
//! its offer, and a relay's two legs against each other.
//!
//! Each is a newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The answer that gave a stream offered at port 0 a live port.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `zero_port_msg`/`answered_ports`, so no other payload deserializes into it;
/// and every other variant requires a key it has not (`rejected_stream_msg`,
/// `media_type_msg`, `direction_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamsRevived {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub zero_port_msg: usize,
    pub zero_port_hop: usize,
    pub zero_port_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The stream positions the offer disabled and the answer re-enabled,
    /// ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, the live port the answer put there. The
    /// two vectors are the same length.
    pub answered_ports: Vec<i64>,
}

/// The description a back-to-back user agent stated on one leg while its two
/// legs were at rest on session plans that disagree.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `relayed_plan_msg`/`plan_differences`, so no other payload deserializes into
/// it; and every other variant requires a key it has not (`zero_port_msg`,
/// `payload_type_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayedPlan {
    /// Index into the view's `msgs` of the relay's description on the leg it
    /// took the call on.
    pub relayed_plan_msg: usize,
    pub relayed_plan_hop: usize,
    pub relayed_plan_ts_us: u64,
    /// Index into the view's `msgs` of the other leg's agreed answer.
    pub other_leg_msg: usize,
    /// Index into the view's `msgs` of the event the two plans were compared
    /// at: the leg the relay took the call on and the other leg alone live.
    pub judged_msg: usize,
    /// The message that ended that rest (the stream's length when none did).
    pub rest_end_msg: usize,
    /// Each disagreement, one line each, never empty on a hit.
    pub plan_differences: Vec<String>,
}
