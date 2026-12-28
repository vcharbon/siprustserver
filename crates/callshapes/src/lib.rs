//! **callshapes** — the composable, cross-platform call-shape catalog
//! (`crates/callshapes/README.md`).
//!
//! A call shape is COMPOSED, not hand-written: a [`ShapePlan`] chains an
//! [`Establishment`] stage, any number of pipeline [`Stage`]s (in-dialog
//! [`Script`]s and dialog-changing [`Transfer`]s — each stage yields the
//! "current dialog" the next stage runs on), and a [`Teardown`] — and compiles
//! to a `scenario_harness::actor::ActorCall` at build time. One shape
//! definition therefore serves every established-dialog context: the same
//! re-INVITE script runs on the initial dialog, the post-reroute dialog, or
//! the post-REFER dialog, depending only on where it sits in the chain.
//!
//! **Routing is abstract.** A stage declares WHAT the SUT must do (deliver to
//! a target, fail over on reject — [`RouteIntent`]); a per-platform
//! [`RouteBinder`] turns that intent into concrete INVITE input. Upstream
//! ships [`EgressBinder`] (the historic `EgressPolicy` / `X-Api-Call` seam);
//! an external platform (e.g. a dialed-number plan) implements its
//! own binder without touching any shape.
//!
//! The shipped catalog ([`shapes`]) builds the hand-written scenarios of
//! `scenario_harness::actor::scenarios` through this algebra: same ids, same
//! downstream contract (stated on each scenario type), the same wire.
//!
//! The [`generator`] composes shapes instead of listing them: it crosses the
//! dimensions of a call (who sends the in-dialog requests, the early
//! requests, the request after the answer, the answering fork, reliable
//! provisionals, the ending, the talk time) into cells, refuses the
//! RFC-illegal ones, and turns each into a [`ShapePlan`]. [`failover`] does the
//! same for a call whose first destination fails and whose second one is tried, and
//! [`setup`] for what one or two destinations ring with before the call's final.

pub mod binder;
pub mod failover;
pub mod generator;
mod held;
pub mod plan;
pub mod setup;
pub mod shapes;
pub mod timers;

pub use binder::{EgressBinder, RouteBinder, RouteIntent};
pub use plan::{
    ByeFeed, CancelAt, DwellKnob, EarlyMethod, Establishment, ForkWinner, Forks, Party, Script,
    ShapePlan, Stage, Teardown, Transfer,
};
