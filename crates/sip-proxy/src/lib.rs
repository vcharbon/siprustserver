//! `sip-proxy`, the stateless SIP front proxy and its load balancer.
//!
//! The proxy is a **stateless** RFC 3261 §16 proxy: it fans new dialogs across a
//! pool of B2BUA workers, pins in-dialog traffic to the chosen worker via a
//! signed Record-Route cookie, and tracks worker liveness with OPTIONS health
//! probes. It does **not** use the transaction layer's FSMs: the branch it
//! pushes on its Via is a function of the message (RFC 3261 §16.11,
//! `branch`), and the CANCEL/ACK hop is a proxy-local LRU keyed on the
//! INVITE transaction as received ([`cancel_lru`]). The To-tag of its own
//! finals is derived from the request (`sip-txn::StatelessTagger`), and every
//! copy of a refused request draws the same answer ([`refusals`]);
//! `sip-clock::Clock` gives its timestamps.
//! See [ADR-0009](../../docs/adr/0009-front-proxy-rust-shape.md).
//!
//! ## Scope
//! - Included: the proxy data path ([`core`]), the load balancer (HRW + signed
//!   cookie + routing matrix, [`strategies`]), the worker registry (static,
//!   simulated, and the composed registry a discovery source feeds), OPTIONS
//!   health probing toward the B2BUA, the per-worker band classification and
//!   AIMD rate-cap token bucket ([`load_observer`]), the metrics and their
//!   Prometheus exposition ([`observability`]), and [`self_gate`], the ELU/CPS
//!   admission gate ([`self_gate::EluCpsGate`]: EWMA-smoothed intake pressure
//!   (packet age at dequeue) + per-class CPS token bucket) shedding external new-dialog
//!   non-emergency INVITEs under self-overload, with the always-admit
//!   [`self_gate::AlwaysAdmitGate`] as the no-protection default, and the
//!   per-call trace tier ([`trace`], ADR-0026: independent sampling on the
//!   initial INVITE, correlation by `Call-ID` only, nothing added to the wire).
//! - Out of scope: the SIP registrar/REGISTER path, the HTTP probe and
//!   `/metrics` server (`probe-http`), and the kubernetes EndpointSlice source
//!   (`topology::K8sMembership`); `sip-proxy-runner` wires both.

// ADR-0051 §3
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod addr;
mod branch;
pub mod cancel_lru;
pub mod closing;
pub mod core;
pub(crate) mod face;
pub mod headers;
pub mod health;
pub mod intake_shed;
pub mod liveness;
pub mod load_observer;
pub mod message_limit;
pub mod observability;
pub mod parse_refusals;
mod poison;
pub mod refusals;
pub mod refused_sample;
pub mod registry;
pub mod resolver;
pub mod security;
pub mod self_gate;
pub mod strategies;
pub mod strategy;
pub mod supervise;
pub mod trace;
pub mod worker_signs;

pub use addr::ProxyAddr;
pub use closing::Closing;
pub use core::{ExternalFaceParts, ProxyCore, ProxyCoreBuilder};
pub use observability::ProxyMetrics;
pub use strategies::{ForwardAllStrategy, IsLinked, LoadBalancerStrategy};
pub use strategy::{
    DecodeResult, RankPlacement, RouteParams, RoutingStrategy, SelectError, SelectOpts,
};
pub use trace::ProxyTraces;
