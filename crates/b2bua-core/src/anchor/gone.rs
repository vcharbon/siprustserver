//! The relay no longer holds a call's session: the call ends. The shell
//! hands the call one internal event of [`GONE_TOPIC`], its outcome naming how
//! the shell learnt it. The core rule `relay-session-gone` ends a call not
//! already ending, as any end the stack decides: a BYE to each confirmed leg,
//! sent behind the ACK of the leg's own 2xx (RFC 3261 §15), a CANCEL to each
//! ringing leg, and a 503 to a caller not answered yet (ADR-0022). The record
//! closes on [`GONE_REASON`], under `Supervisor` once the caller holds a 2xx,
//! under `Admission` before. The release of the session stays owed: the relay
//! answers that it holds none.

use b2bua_sdk::model::{Match, RuleContext, RuleDefinition, RuleHandleResult, CORE_LAYER};
use call::TerminationCause;

/// The topic of the internal event that tells a call its relay session is
/// gone.
pub const GONE_TOPIC: &str = "relay-session-gone";

/// The reason the closing CDR event of a call whose relay session is gone
/// carries.
pub const GONE_REASON: &str = "relay-session-gone";

/// The rule that ends a call whose relay session is gone: CORE, its match
/// unique to its topic, not run while the call terminates.
pub fn session_gone_rules() -> Vec<RuleDefinition> {
    vec![RuleDefinition::core(
        "relay-session-gone",
        CORE_LAYER,
        &[],
        Match::internal_event().topic(GONE_TOPIC),
        end_the_call,
    )]
}

fn end_the_call(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let cause = if ctx.call.caller_answered() {
        TerminationCause::Supervisor
    } else {
        TerminationCause::Admission
    };
    crate::rules::defaults::teardown_on_the_wire(ctx, GONE_REASON, cause)
}
