//! The decision-log append: the one writer of
//! [`Call::decision_log`](crate::model::Call) and of the ordinal every
//! message-ring entry and CDR event is stamped with.

use crate::model::{Call, DecisionKind, DecisionMark};

/// Record that a decision of `kind` was applied to the call at `at_ms`:
/// bumps `Call::decision_ordinal` and appends the mark carrying it, so the
/// next message or event written reads the new count. The ordinal saturates
/// at `u32::MAX`, where later marks share it.
pub fn mark_decision(
    call: &mut Call,
    at_ms: i64,
    kind: DecisionKind,
    leg_id: Option<String>,
    label: Option<String>,
) {
    call.decision_ordinal = call.decision_ordinal.saturating_add(1);
    call.decision_log.push(DecisionMark {
        ordinal: call.decision_ordinal,
        at_ms,
        kind,
        leg_id,
        label,
    });
}
