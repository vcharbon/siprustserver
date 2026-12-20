//! The payloads of the evidence on a reliable provisional its UAC never
//! PRACKed, and on a PRACK sent into an early dialog already ended (RFC 3262 §4).
//!
//! A newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The reliable provisional the UAC took and never PRACKed.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `provisional_msg` with `rseq` and `window_us` and no key past them but its
/// own optional ones.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unacked {
    /// Index into the view's `msgs` of the provisional the emitter took.
    pub provisional_msg: usize,
    pub provisional_hop: usize,
    pub provisional_ts_us: u64,
    /// The provisional's `RSeq` — what the missing PRACK's RAck would name.
    pub rseq: u64,
    pub status: u16,
    /// How long the dialog stayed observably alive after the provisional
    /// arrived, microseconds: the time the UAC demonstrably had to PRACK
    /// in. At least the rule's window, or (in an open observation) there
    /// is no hit.
    pub window_us: u64,
    /// When the UAC's own CANCEL of the INVITE left it, where that was
    /// before the provisional arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_ts_us: Option<u64>,
    /// The status of the INVITE's first final at the UAC, and when it
    /// arrived; `None` where none did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_ts_us: Option<u64>,
}

/// The PRACK a UAC sent after it ACKed the 3xx–6xx final that ended the early
/// dialog the PRACK names.
///
/// Untagged and unambiguous both ways: it is the only payload carrying
/// `late_prack_msg`, and it carries none of the required keys of any other.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrackAfterFailure {
    /// Index into the view's `msgs` of the PRACK the emitter sent.
    pub late_prack_msg: usize,
    pub late_prack_hop: usize,
    pub late_prack_ts_us: u64,
    /// The `RAck` response-num it named.
    pub rack_rseq: u64,
    /// The status of the INVITE's first final at the emitter.
    pub final_status: u16,
    /// Index into the view's `msgs` of the emitter's own ACK of that final
    /// (RFC 3261 §17.1.1.3): the proof it had processed the final.
    pub failure_ack_msg: usize,
    pub failure_ack_hop: usize,
    pub failure_ack_ts_us: u64,
    /// Observation-time distance from that ACK to the PRACK, microseconds.
    pub since_ack_us: u64,
}
