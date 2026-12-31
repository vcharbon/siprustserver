//! The basic-B2BUA default rule set (CORE_LAYER): the bridged-call lifecycle
//! INVITE → 18x → 200 → ACK → in-dialog → BYE, plus CANCEL, b-leg failure,
//! failover resolution, and the housekeeping timers.
//!
//! - `compose` — which rule families make up the default set, in which
//!   priority order, and the compose-time opt-out seam ([`ComposeOptions`]).
//! - `core_rules` — the CORE_LAYER rules themselves, one exhaustive
//!   registration list.
//! - `failover_rules` — the CORE_LAYER failover resolution the list
//!   registers in its place: one rule per `/call/failure` outcome.
//! - `handle_481` — what a 481 ends: the dialog it answers in, when that
//!   dialog still stands, and with it the call.
//! - `keepalive` — the in-dialog OPTIONS probe, and the legs it leaves out.
//! - `non_invite_failure` — the failures to a PRACK or a NOTIFY that are not
//!   relayed back: a relayed PRACK's answered 200, this stack's own absorbed.
//! - `reaper_verdicts` — the bodies of the rules that handle the call
//!   reaper's verdicts (ADR-0020).
//! - `request_timeouts` — what a transaction timeout means before its INVITE
//!   readings: a request record's by origin and method table, a leg going
//!   away, a straggler's release (ADR-0055 §2).
//! - `route_fold` — the shared route-shaped-payload parser + parity actions
//!   both async route folds (`call-failure-result`, `call-release-result`)
//!   apply identically.
//! - `session_expiry` — the end of a call one of whose sessions nobody
//!   refreshed (ADR-0094).
//! - `session_refresh` — the refresh of a session this stack runs, and what
//!   its answer or its silence means (ADR-0094).
//! - `update_answers` — the UPDATEs answered here rather than relayed: glare,
//!   no relayable peer dialog, and the refresh of a session this stack runs.
//!
//! The 18x-policy and transfer rule families do NOT live here — see
//! `rules::relay_first_18x`, `rules::promote_pem`, `rules::refer_transfer`.

mod compose;
mod core_rules;
mod failover_rules;
mod handle_481;
mod keepalive;
mod keepalive_failure;
mod non_invite_failure;
mod re_ack;
mod reaper_verdicts;
mod reinvite_cancel;
mod request_timeouts;
mod route_fold;
mod session_expiry;
mod session_refresh;
mod straggler;
mod unreached_relay;
mod update_answers;

pub use compose::{default_rules, default_rules_with, ComposeOptions};
pub(crate) use core_rules::{rack_tokens, still_owed_bare_ack, unacked_2xx_give_up_actions};
pub(crate) use reaper_verdicts::force_terminal_actions;
#[cfg(feature = "media")]
pub(crate) use reaper_verdicts::teardown_on_the_wire;
pub use route_fold::{
    fold_lands_on_going_away_call, parse_header_updates, parse_label, parse_route_fold,
    parse_service_ext, route_fold_parity_actions, stated_home,
};
