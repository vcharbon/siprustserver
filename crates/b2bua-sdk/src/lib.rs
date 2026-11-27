//! # b2bua-sdk — the public Rule SDK (ADR-0016 X6)
//!
//! The minimal, dogfood-driven surface a **callflow service** is authored
//! against. It is a *lower* crate: `b2bua` depends on `b2bua-sdk`, never the
//! reverse, so an out-of-tree service crate (e.g. `announcement`) can
//! build a per-call state machine while depending on **only** `b2bua-sdk` — it
//! has no path to `b2bua`'s internals.
//!
//! What lives here is the authoring vocabulary, not the engine:
//! - the [`define_service!`] / [`sm_rule!`] macros (the declarative authoring DSL);
//! - the rule-engine model — [`Match`](model::Match), [`RuleAction`](model::RuleAction),
//!   [`RuleDefinition`](model::RuleDefinition), [`RuleContext`](model::RuleContext);
//! - the service registry types [`ServiceSeed`](service::ServiceSeed) /
//!   [`ServiceDef`](service::ServiceDef);
//! - the inputs a rule reads — [`CallEvent`] and
//!   [`B2buaConfig`].
//!
//! The engine that *runs* these (the `ActionExecutor`, the invariant enforcer,
//! the dispatcher, the composition glue `compose_rules`/`seed_services`) stays
//! in `b2bua`. The boundary is realised with **curated re-exports** of the
//! internal `RuleAction` (a soft boundary, less glue) rather than a distinct
//! mapped SDK type (ADR-0016); the `announcement` crate compiles against this
//! surface alone.

// The panic set and the overflow lint at deny outside test code (ADR-0051 §2, §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::iter_over_hash_type,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod body;
pub mod caller_invite;
pub mod caller_tags;
pub mod config;
pub mod consult_headers;
pub mod effect;
pub mod event;
pub mod failure_image;
pub mod fold_payload;
pub mod glare;
pub mod glare_wait;
pub mod header_update;
pub mod in_dialog_relay;
pub mod leg_end;
pub mod leg_origin;
pub mod lifecycle;
mod matcher;
pub mod model;
pub mod open_offer;
pub mod provisional;
pub mod reason_phrase;
pub mod redirect_contact;
pub mod relayed_final;
pub mod release_reason;
mod request_record;
pub mod rewrite;
pub mod rule_call;
mod rule_context;
mod rule_definition;
mod rule_diagnostic;
mod rule_handle_result;
pub mod sdp_form;
pub mod service;
pub mod service_params;
pub mod timer_delay;
mod txn_timeout;

/// The framework-type façade the [`define_service!`] / [`sm_rule!`] macros
/// reference through `$crate::rules::…`, and the curated surface a service crate
/// imports (`use b2bua_sdk::rules::*`).
pub mod rules {
    pub use crate::body::{Body, BodyAuthor};
    pub use crate::leg_end::LegEnd;
    pub use crate::lifecycle::{AttemptOpening, LifecycleEvent, RouteAnswer};
    pub use crate::model::{
        Effect, EffectKind, GlareRefusal, Match, MatchKind, MessageTransform, RuleAction, RuleCall,
        RuleContext, RuleDefinition, RuleHandleResult, StatusMatch, TimerDelay, CORE_LAYER,
        SERVICE_LAYER,
    };
    pub use crate::provisional::{
        absorbed_provisional_actions, originator_final_sent, reliable_rseq, shown_to_no_one,
    };
    pub use crate::relayed_final::RelayedFinal;
    pub use crate::service::{ServiceDef, ServiceSeed, Terminal};
    pub use sip_message::draft::Entry;
    pub use sip_message::header::HeaderName;
    pub use sip_message::{mscml, Method, SipRequest};
    // NOTE: `Call` is deliberately NOT re-exported here (ADR-0020 X8) — rules
    // read through the [`RuleCall`](crate::model::RuleCall) view. The full
    // struct stays nameable only as `b2bua_sdk::service::Call`, for the
    // `ServiceSeed::data_write` installer.
    pub use call::helpers::leg_kind;
    pub use call::{
        AttemptCause, AttemptId, AttemptOutcome, CdrEventType, Direction, Leg, LegKind, LegState,
        MachineId, StateLabel, TerminationCause, TimeoutKind, TimerKey, TimerScopeKind, TimerType,
    };
}

pub use config::B2buaConfig;
pub use event::CallEvent;
pub use leg_origin::{LegOrigin, OriginAddress, OwnedOrigin};
pub use sdp_form::{AsWritten, SdpCrossing, SdpForm, SdpFormPolicy};
pub use service_params::ServiceParams;
