//! `call-limiter` — a concurrent-call limiter keyed by the call, served as a
//! dedicated HTTP process and shared cluster-wide.
//!
//! This crate is b2bua-agnostic. It carries:
//! - [`CallStore`] — the keyed core: per call the entries it holds, the change
//!   number of its last admit and a lease, per id the live count. One `admit`
//!   replaces a call's whole set atomically, checked net of the set it already
//!   holds and refused when older than the set held; `release` is
//!   idempotent by call; `refresh` extends the lease, or re-creates a set the
//!   store no longer holds; a lapsed lease drops the set.
//! - [`LimiterServer`] — an [`http_net::HttpService`] routing `/v1/*` +
//!   `/metrics` + `/healthz` onto the core (`/v1/health` reads the store).
//! - [`LimiterMetrics`] — global counters + gauges (no per-id labels).
//!
//! The [`wire`] DTOs of the HTTP API (every request names its call) and the
//! lease bounds live in `call-limiter-wire`, which the HTTP client in `b2bua`
//! depends on alone; the client and its fail-open policy live in `b2bua`.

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

mod catalogue;
mod metrics;
pub mod poison;
mod server;
mod store;

pub use call_limiter_wire as wire;
pub use call_limiter_wire::{DEFAULT_LEASE_SEC, MAX_LEASE_SEC};
pub use catalogue::FAMILIES;
pub use metrics::LimiterMetrics;
pub use server::LimiterServer;
pub use store::{AdmitResult, CallStore, LimiterConfig, RefreshResult, Refreshed, StoreStats};
