//! sip-net-testkit — the test support of the SIP signaling network layer.
//!
//! Every type here implements or wraps the
//! [`SignalingNetwork`](sip_net::SignalingNetwork) seam:
//!   - [`SimulatedSignalingNetwork`] — in-memory routing fabric ([`simulated`]),
//!     and its connections ([`streams`]).
//!   - [`RecordingSignalingNetwork`] — the decorator ([`contracts`]) that wraps
//!     either impl with the typed `layer-harness` `Recorder` channel and the
//!     RFC audit over the recording ([`rfc_audit`], whose rule bodies live once
//!     in `rfc-rules`), plus the caller-side precondition decorator
//!     [`ParanoidSignalingNetwork`]. ADR-0004 states the wrapper pattern.
//!   - [`media`] — the media plane of the recording: each datagram between
//!     two media binds, those made through the recording's [`MediaView`],
//!     and each datagram of a bind made through its outside view, one
//!     `rtp_trace::MediaRecord`, on a channel of its own beside the SIP
//!     events, never in the SIP projection or the audit.
//!   - [`report`] — the wire-trace projection of a recording; [`repeat`] — the
//!     RFC 3261 §17.2 repeat classification; [`RandomLoss`] — the fabric's
//!     random-loss model; [`NamedLoss`] — one named message of a call lost
//!     once; [`holdable`] — which datagrams a random fault
//!     model may delay in the network; [`path`] — the network between one party
//!     and the system: loss, delay, repeats, an address translator; [`Flood`] — an endpoint whose inbound queue an
//!     overload holds non-empty.
//!
//! The crate declares no purity tier (ADR-0051 §1): a production binary that
//! links it fails the closure check.

mod audit_rules;
mod audit_view;
mod audit_violation;
pub mod contracts;
mod event;
pub mod flood;
mod hold;
pub mod loss;
pub mod media;
mod media_view;
mod named_loss;
mod paranoid;
pub mod path;
mod peers_by_address;
pub mod repeat;
pub mod report;
pub mod rfc_audit;
pub mod simulated;
mod stream_binds;
mod stream_losses;
pub mod streams;
mod wire_stamp;

// sip-net's modules, imported under the paths this crate's modules read them by.
use sip_net::{net, pre_ingress, queue, types};

pub use contracts::{
    audit_visible_event, cross_audit_event, with_all_contracts, CrossMessageAuditRule,
    ParanoidSignalingNetwork, PeerAuditRule, PositionedFinding, RecordingSignalingNetwork,
    ScopedAuditOptions, SendOutcome, SignalingAuditViolation, SignalingNetworkEvent, SipSeen,
    WireStamp, WrappedNetwork, SIGNALING_TAG,
};
pub use flood::Flood;
pub use hold::holdable;
pub use loss::RandomLoss;
pub use media::{media_records, media_trace, MediaEvent, Settled, MEDIA_TAG};
pub use media_view::{BeneathRecording, MediaView};
pub use named_loss::{Named, NamedLoss, NamedLossWatch};
pub use peers_by_address::PeersByAddress;
pub use report::{
    take_pairings, to_sip_entries, wire_positions_by_stamp, RecordedSipEntry, RecvNote,
};
pub use rfc_audit::capture_index::{CaptureIndex, Captured, DialogKey, Kind, Transaction, TxnKey};
pub use rfc_audit::wire_adapter::{
    rfc_finding_inside_sut, rfc_rule_gates_sut, rfc_rule_informative_inside_sut,
};
pub use rfc_audit::{
    audit_wire_entries, bind_roles_of, evaluate_rfc_audit, evaluate_rfc_findings,
    recorded_loss_facts, rfc_cross_message_rules, rfc_cross_message_rules_scoped, AuditPass,
    CrossMessageRules, Projections, RfcAudit, RfcFinding,
};
pub use simulated::{Fate, FlowPick, SendDelay, SendFate, SendFault, SimulatedSignalingNetwork};
pub use stream_binds::{SecuringAt, StreamBinds};
pub use streams::{Cutting, Dial, Dialling, SimulatedStreams};
