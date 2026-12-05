//! The mux's catalogued metric families, under the names the load
//! generator's `/metrics` publishes them: the demux's canaries and the
//! simulated loss, each series led by the load stream. A user's catalogue
//! lists them beside its own families.

use metric_catalogue::{Dim, Family, Labels};
use sip_message::method::Method;

use crate::OrphanReason;

/// The load stream a process runs: every family's first label.
pub const STREAM: Dim = Dim::new("stream", &[]);
/// The stream a series names before the run names one.
pub const DEFAULT_STREAM: &str = "main";

const ORPHAN_REASON_VALUES: [&str; 7] =
    metric_catalogue::label_values!(OrphanReason::ALL, OrphanReason::label);
/// Why a datagram matched no call, indexed like `OrphanReason::ALL`.
pub const ORPHAN_REASON: Dim = Dim::new("reason", &ORPHAN_REASON_VALUES);

const ORPHAN_METHOD_VALUES: [&str; 15] = {
    let mut out = ["none"; 15];
    let mut i = 0;
    while i < Method::NATIVE_TOKENS.len() {
        out[i] = Method::NATIVE_TOKENS[i];
        i += 1;
    }
    out
};
/// An orphan's CSeq method: every native method, then `none` for a datagram
/// without one; an extension method gets its own series, under the cap.
pub const ORPHAN_METHOD: Dim = Dim::new("method", &ORPHAN_METHOD_VALUES);

pub const MUX_ORPHAN: Family = Family::counter(
    "loadgen_mux_orphan_total",
    Labels::Product(&[STREAM, ORPHAN_REASON, ORPHAN_METHOD]),
    "Inbound datagrams that matched no call, by reason and CSeq method.",
)
.capped(&MUX_ORPHAN_OVERFLOW, &["method"]);

pub const MUX_REGISTRY_SIZE: Family = Family::gauge(
    "loadgen_mux_registry_size",
    Labels::Product(&[STREAM]),
    "Live demux entries (leak canary).",
)
.semi_open();

pub const MUX_PENDING_EXPIRED: Family = Family::counter(
    "loadgen_mux_pending_expired_total",
    Labels::Product(&[STREAM]),
    "Pending callee legs reaped (never arrived).",
)
.semi_open();

pub const MUX_UNCLAIMED: Family = Family::counter(
    "loadgen_mux_unclaimed_total",
    Labels::Product(&[STREAM]),
    "Initial INVITEs on a known call that no pending claim accepted.",
)
.semi_open();

pub const MUX_TOKEN_COLLISION: Family = Family::counter(
    "loadgen_mux_token_collision_total",
    Labels::Product(&[STREAM]),
    "Token-slot registration draws refused: token already owned by a concurrent call (up to KEY_DRAWS per call).",
)
.semi_open();

pub const MUX_CALLER_KEY_MISMATCH: Family = Family::counter(
    "loadgen_mux_caller_key_mismatch_total",
    Labels::Product(&[STREAM]),
    "Caller INVITEs refused before the wire: From user is not the call key (from-user correlation).",
)
.semi_open();

pub const MUX_KEY_COOLING: Family = Family::counter(
    "loadgen_mux_key_cooling_total",
    Labels::Product(&[STREAM]),
    "From-user draws refused: the key's previous call ended not ok within 64*T1 (up to KEY_DRAWS per call).",
)
.semi_open();

pub const MUX_CLAIM_UNFIRED: Family = Family::counter(
    "loadgen_mux_claim_unfired_total",
    Labels::Product(&[STREAM]),
    "Claims released without firing (expected inbound leg never came).",
)
.semi_open();

pub const MUX_LATE_ANSWERED: Family = Family::counter(
    "loadgen_mux_late_retransmission_answered_total",
    Labels::Product(&[STREAM]),
    "Requests the mux answers for a call it no longer runs: a retransmission drawing the final its agent sent (RFC 3261 Timer J), a CANCEL drawing a 200 or a 481 (RFC 3261 9.2).",
)
.semi_open();

pub const MUX_INBOX_DROP: Family = Family::counter(
    "loadgen_mux_inbox_drop_total",
    Labels::Product(&[STREAM]),
    "Datagrams dropped on a full call inbox.",
)
.semi_open();

pub const MUX_DELIVERED: Family = Family::counter(
    "loadgen_mux_delivered_total",
    Labels::Product(&[STREAM]),
    "Datagrams demuxed to a call.",
)
.semi_open();

pub const DROP: Family = Family::counter(
    "loadgen_drop_total",
    Labels::Product(&[STREAM, Dim::new("dir", &["out", "in"])]),
    "Datagrams dropped by the simulated packet-loss model, by direction.",
)
.semi_open();

pub const MUX_ORPHAN_OVERFLOW: Family = Family::counter(
    "loadgen_mux_orphan_overflow_total",
    Labels::None,
    "observations of loadgen_mux_orphan_total past its cap, each counted on its series whose method reads _overflow",
);
