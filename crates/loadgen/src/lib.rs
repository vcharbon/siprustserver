//! `loadgen` — a SIP load generator that reuses the functional
//! `scenario-harness` choreography as a partial SIPp substitute.
//!
//! It mixes basic load (the kind SIPp does well) with complex flows SIPp can't
//! easily express (REFER blind transfer, re-INVITE, OPTIONS-keepalive long hold)
//! against the **real** cluster, with a managed call rate, bounded memory, and
//! dual reporting: a live Prometheus `/metrics` surface and live report page,
//! plus an on-disk report
//! with bounded per-`(scenario × result-class)` callflow samples (including OK,
//! so OK vs failing flows are comparable).
//!
//! # How it stays cheap
//!
//! The reusable call logic lives in [`scenario_harness`]'s `Send` [`Agent`]
//! choreography (`try_*` fallible methods + best-effort teardown), bound through
//! the `Send` [`scenario_harness::AgentBinder`] — NOT the `!Send` `Harness`. So
//! every call is an ordinary `tokio` task on a shared multi-threaded runtime
//! (thousands concurrent, flat memory), and *recording* is a per-call opt-in
//! decided by the sampling gate
//! ([`Reporter::should_record`](report::Reporter::should_record)) — no OS
//! thread per call, recorded or not.
//!
//! # Pieces
//!
//! - [`scenarios`] — re-exports the shared [`LoadScenario`]
//!   trait, the scenario bodies (`scenario_harness::realcall`), and the unified
//!   open shape registry ([`ShapeRegistry`]) whose
//!   per-shape [`ShapeDescriptor`]s the driver's
//!   [`MixEntry`] is built from.
//! - [`driver`] — the CPS governor + max-in-flight semaphore + per-call
//!   `catch_unwind` boundary + [`scope`]-based teardown.
//! - `settlement` — a finished call, from its Load body's return to its
//!   facts freed: hold or settle in place, audit, class, record.
//! - [`app`] — the whole CLI application ([`app::main`]) behind the
//!   [`app::Product`] seam: a product names its bin, adds its flags and builds
//!   the [`ShapeRegistry`] they select, so its load bin is one line (the
//!   shipped bin passes [`app::Shipped`]).
//! - [`outcome`] — one `call-outcome.v1` record per call placed, from what
//!   the call's endpoints saw on the wire.
//! - [`report`] — bounded-memory counters, latency histograms, sampling gate,
//!   Prometheus text, on-disk report.
//! - `call_rtt` — one call's SIP round trips, held by the call and folded
//!   into the reporter when it ends (the mux dispatch path never takes the
//!   reporter's lock).
//! - `hist` — the fixed-bucket histogram behind every latency the report
//!   holds: whole calls and checkpoints, and SIP round trips.
//! - [`class`] — result classification, the shape's expected reject a
//!   non-failure class of its own.
//! - [`mux`] — the multiplexed SIP transport; its `rtt` module times each SIP
//!   exchange that holds no scripted timer (request → 100 / 18x / final,
//!   2xx → ACK) into `loadgen_rtt_seconds{stream,shape,exchange}`.
//!
//! [`Agent`]: scenario_harness::Agent

pub mod app;
pub mod beside;
mod call_rtt;
mod call_task;
pub mod case;
pub mod catalogue;
pub mod class;
pub mod connections;
pub mod ctx;
pub mod driver;
#[cfg(test)]
mod driver_future_size;
mod hist;
mod loss_store;
mod metrics_server;
mod mix_entry;
pub use sip_mux as mux;
pub mod outcome;
pub mod rate;
pub mod report;
pub mod scenarios;
pub mod scope;
mod settlement;
use mux::timers;
pub mod waiver;

pub use beside::{Beside, BesideCall, Starting};
pub use case::{DwellOverrides, LoadCase, ResolvedCall};
pub use catalogue::CATALOGUE;
pub use class::{CallOutcome, Panicked, ResultClass};
pub use ctx::{CallCtx, CallEnv, CoreIdentity, CorrelationStamp};
pub use driver::{
    CallConfig, CallFaults, CallTuning, Driver, DriverCfg, FaultsOf, LossViews, MuxTransport,
    OneCall, STOP_BOUND,
};
pub use loss_store::loss_fact_store;
pub use metrics_server::{serve_metrics, serve_metrics_on, LiveReport, MetricsSurface};
pub use mix_entry::MixEntry;
pub use mux::{
    labelled_prefix_leg_picker, prefix_leg_picker, CallRouting, ClaimRule, Correlation, DropDir,
    EndpointSpec, Exchange, LegInfo, LegPicker, MuxCore, Role, RttSink, TargetedDrop,
};
pub use rate::{Governor, RateHandle};
pub use report::{CallEvidence, JudgeBytes, JudgeTally, Reporter, ReporterCfg, SERIES_TICK};
// The machine-readable run index (`load-result.json`) the reporter writes, from
// the e2e axis data model. Re-exported so the CLI/tests use
// one path (`loadgen::LoadRunIndex`) without a direct e2e-model dependency.
pub use e2e_model::{
    Canaries, CheckSummaryRow, CheckpointRow, CountRow, LatencyRow, LoadRunIndex, LoadRunMeta,
    Progress, SampleGroup, SeriesPoint,
};
pub use scenarios::{
    LegSpec, LoadScenario, ScenarioId, ScenarioInputs, ShapeDescriptor, ShapeRegistry,
};
pub use scope::CallScope;
// The environment axis shared with the e2e framework: the egress policy a run's
// `CallConfig`/`CallEnv` carries (authored via `e2e_model::EndpointConfig.egress`,
// domain types hosted in `scenario_harness::egress`).
pub use scenario_harness::egress::{ApiCall, CalleeTarget, EgressPolicy, EgressRewrite};
