//! `referTransfer` — the REFER-driven blind-transfer service. A bridged B leg
//! REFERs; `/call/refer` authorizes; the B2BUA dials the transfer target C on
//! held SDP, asks C for an offer by an offerless re-INVITE, carries it to A and
//! A's answer back to C in the ACK (ADR-0074), then merges A↔C
//! and releases B. Once told of C's answer (sipfrag 200), B's BYE ends B alone.
//!
//! - `seed` — the CORE_LAYER rules that run BEFORE the transfer slice exists
//!   (intercept the first REFER, reject Replaces / a-leg REFER).
//! - `machine` — the phase-gated SERVICE_LAYER rules (ADR-0016 machine) plus
//!   the cursor projection.
//! - `notify` — the RFC 3515 sipfrag progress-NOTIFY vocabulary.
//!
//! Per-call state lives on the typed `Call.transfer` slice; rules are stateless
//! `fn`s that read `ctx.call.transfer_state()` and emit `SetTransfer` to
//! advance the phase. An attended transfer (`?Replaces=`) is rejected 501.

mod machine;
mod notify;
mod seed;

pub(crate) use machine::{give_way_to_replacement, parked_a_realign};
pub use machine::{project_cursor, transfer_rules, transfer_service_def};
pub use seed::transfer_seed_rules;

use b2bua_sdk::model::{RuleAction, RuleHandleResult};

fn ok(actions: Vec<RuleAction>) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(actions))
}
