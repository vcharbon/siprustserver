//! The landing pass a turn's result takes before the shell persists it
//! (ADR-0052 §6): the answer deadlines of the requests the turn sent off its
//! turn and the requests themselves, the refresh arming, the session timers the call
//! runs itself (ADR-0094) and the stated headers on every outbound message, the
//! rewrite point's edits of every outbound message (ADR-0078), the
//! finals it sends to non-INVITE requests and re-INVITEs, the target refreshes it answers, the message
//! ring's record of what the turn sends and the turn's seal. `config` is the
//! configuration the turn's call reads, the one of the generation it pinned
//! where the node holds it.

use std::time::Duration;

use call::helpers::{seal_termination_seq, seal_turn};

use crate::answer_deadline::AnswerBudgets;
use crate::config::B2buaConfig;
use crate::effects::HandlerResult;

/// The values the landing pass reads, which the shell computes from its
/// handles.
pub struct Landing<'a> {
    /// The configuration the turn's call reads.
    pub config: &'a B2buaConfig,
    /// The budgets the requests sent off a call's turn are answered by.
    pub budgets: AnswerBudgets,
    /// The limiter's refresh period.
    pub refresh_period: Duration,
}

/// `result` as it lands at `now_ms`.
pub fn land(result: HandlerResult, landing: &Landing<'_>, now_ms: i64) -> HandlerResult {
    // Every request sent off the call's turn has its answer's deadline on
    // the record the turn lands (ADR-0039).
    let result = crate::answer_deadline::arm(result, &landing.budgets, now_ms);
    // ... and is itself on that record, which a node serving the call sends
    // again from.
    let result = crate::off_turn::record(result, now_ms);
    // A counted live call always has its refresh armed within one refresh
    // period of the learnt lease, before the record lands: the one arming of
    // the refresh, for the admitting turn, the refresh turn and every other.
    let result = crate::limiter::call::arm_refresh(result, now_ms, landing.refresh_period);
    let result = crate::session_timers::send::state_own(result, now_ms);
    // Every message the turn sends takes the call's stated headers before the
    // ring records it or the wire sees it.
    let result = crate::rules::stated_headers::stamp_outbound(
        result,
        &landing.config.parser_limits.first_ingress,
    );
    // ADR-0078
    let result = crate::rewrite::rewrite_outbound(result, landing.config);
    let result = crate::answered_finals::retain(result, now_ms);
    let result = crate::rules::actions::target_refresh::settle_answered(result);
    // What the turn sends is on the record before the record lands, and a
    // termination this turn began is cut after it: every ring entry with
    // `seq <= termination.last_seq` was received or sent as part of
    // beginning the termination, every later one came after (the peer's 200
    // to the relayed BYE, the ACK to a 487). The turn is sealed with it, so
    // the next turn's entries take the next number. With the ring off the
    // cut stays `0`.
    match crate::message_ring::Ring::of(landing.config) {
        Some(ring) => HandlerResult {
            call: {
                let mut call = ring.sent(result.call, &result.effects.outbound, now_ms);
                seal_termination_seq(&mut call);
                seal_turn(&mut call);
                call
            },
            effects: result.effects,
        },
        None => result,
    }
}
