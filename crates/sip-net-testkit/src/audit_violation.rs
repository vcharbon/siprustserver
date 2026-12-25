//! What fails a layer close, and the failure it answers.

use layer_harness::LaneKey;

/// The audit anomaly kinds this layer owns; the layer-close failure decision
/// fails on any of these whose severity is non-advisory.
pub(crate) fn is_audit_kind(kind: &str) -> bool {
    matches!(
        kind,
        "signalingAudit" | "queueLeak" | "undeliverable" | "inFlightImbalance" | "streamLoss"
    )
}

/// Surfaced by [`RecordingSignalingNetwork::close`](crate::RecordingSignalingNetwork::close) when a non-advisory audit
/// finding is on the ledger.
#[derive(Debug, Clone, thiserror::Error)]
#[error("signaling audit [{check}]: {detail}")]
pub struct SignalingAuditViolation {
    pub check: String,
    pub detail: String,
    pub bind_key: Option<LaneKey>,
}
