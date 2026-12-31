//! What ends a call on the session timer the stack runs on one of its legs
//! (RFC 4028 §10, ADR-0094): the leg's expiry, which every refresh puts off,
//! whichever side owed the one that did not come.

use b2bua_sdk::model::{Match, RuleAction, RuleDefinition};
use call::{CallModelState, CdrEventType, TerminationCause, TimeoutKind, TimerType};

use super::core_rules::{ok, rule};

/// The reason the CDR's timeout event and the termination name.
const REASON: &str = "session-expired";

/// `session-expired`: the session of a leg ran out, and the call ends by that
/// leg; `BeginTermination` BYEs both.
pub(super) fn session_expired_rule() -> RuleDefinition {
    rule(
        "session-expired",
        &[],
        Match::timer().timer_type(TimerType::SessionExpiry).call_state(CallModelState::Active),
        |ctx| {
            let leg_id = ctx.source_leg_id.to_string();
            ok(vec![
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Timeout,
                    leg_id: leg_id.clone(),
                    status_code: None,
                    reason: Some(REASON.into()),
                },
                RuleAction::BeginTermination {
                    reason: Some(REASON.into()),
                    cause: TerminationCause::Timeout(TimeoutKind::SessionExpired),
                    by_leg: Some(leg_id),
                },
            ])
        },
    )
}
