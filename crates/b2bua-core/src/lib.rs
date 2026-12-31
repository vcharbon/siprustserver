//! `b2bua-core` — the B2BUA's decision core (ADR-0052): what a call's turn
//! decides, as a function of its inputs. The shell (`b2bua`) owns every
//! effect: the router, the store, replication, the timers, the limiter
//! worker, the decision engines, the CDR writer, the metrics and the trace
//! registry. It hands each turn the per-process values, the call, the event
//! as it resolved it, the caller's INVITE, the turn's clock reading, the wire
//! faults armed at its start and the turn's identifier source, and drains
//! what the turn notes.
//!
//! - [`rules`] — the rule engine and every rule family, the action executor
//!   and vocabulary, the invariants, relay construction;
//! - [`rule_chain`] — the per-turn framework around the rules;
//! - [`dialog_gate`] — what the dialog gate makes of a message before any
//!   rule reads it;
//! - [`session_timers`] — the session timers the stack runs itself;
//! - [`landing`] — the pass a turn's result takes before the shell persists it;
//! - [`initial_invite`], [`decision`] — the initial INVITE's folds and the
//!   decision DTOs;
//! - [`effects`] — the effect vocabulary a turn returns;
//! - [`unheld_response`] — the answer to a response for a call no node holds;
//! - [`copy_schedule`] — whether a peer's copy of an INVITE final is owed its
//!   ACK again;
//! - [`turn_scope`], [`turn_notes`], [`wire_fault_set`], [`owners`] — a turn's
//!   inputs and what it reports;
//! - [`caps`] — the per-call caps a turn is held to, and the trip that
//!   replaces its result (ADR-0057).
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

#[cfg(feature = "media")]
pub mod anchor;
#[cfg(not(feature = "media"))]
#[path = "anchor_off.rs"]
pub(crate) mod anchor;
pub mod answer_deadline;
pub mod answered_finals;
pub mod attempts;
pub use b2bua_sdk::caller_tags;
pub mod caps;
pub mod config;
pub mod config_generation;
pub mod consult_budget;
pub mod copy_schedule;
pub(crate) mod core_slot;
pub mod decision;
pub mod decision_log;
pub mod destination_allowlist;
pub mod dialog_gate;
pub mod effects;
pub mod failure_terminate;
pub mod failure_unavailable;
pub mod fold_payload;
pub mod initial_invite;
pub mod landing;
pub mod limiter;
pub mod message_ring;
pub mod obligations;
pub mod off_turn;
pub mod owners;
pub mod reaper_verdict;
pub mod rewrite;
pub mod ring_deadline;
pub mod rule_chain;
#[cfg(any(test, feature = "testkit"))]
pub mod rule_fixture;
pub mod rules;
pub mod session_timers;
pub mod stack_identity;
pub(crate) mod stored_image;
#[cfg(any(test, feature = "testkit"))]
pub mod test_call;
pub mod timer_arm;
#[cfg(any(test, feature = "testkit"))]
pub mod turn_driver;
pub mod turn_notes;
pub mod turn_scope;
pub mod undecided;
pub mod unheld_response;
pub mod unread_description;
pub mod wire_fault_set;
