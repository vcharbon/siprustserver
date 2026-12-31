//! The two limits on what a call takes in its window, the time between two
//! keepalive fires, the first from its INVITE, and the teardown of the call
//! that passes one. `max_messages_per_call` bounds the SIP messages the
//! transaction layer hands the call: a packet trace also shows what the stack
//! sent and what the layer absorbed (a 100, a retransmission, most ACKs to a
//! refusal). `max_events_per_call` bounds every event, a message, a timer fire
//! and an answer to the stack's own work alike, so a loop of the stack's own
//! ends too. The event that passes a limit is served, then the call ends
//! through the standard executor. An event the shell serves outside the rules,
//! a response it drops unread among them, counts as any other ([`count`],
//! [`count_own`]), and the call it takes past a limit ends on a turn of its own
//! ([`runaway_turn`]), behind it. What neither limit counts: ADR-0057 §1.
//!
//! A call going away is held to twice each limit, so its teardown takes one
//! window's worth at least: every collection a peer can grow there takes a
//! message for each entry, so these limits bound them all where the per-call
//! caps are off. Past one the call ends at once, its CDR written, what it held
//! to send sent and nothing further ([`RuleAction::TerminateCall`]): what its
//! peers still send is answered on no call's behalf.

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::failure_image::no_failure_image;
use b2bua_sdk::model::RuleAction;
use call::{Call, CallModelState, Direction, LegState, TerminationCause, TimerType};

use super::{enforced, fired, settle_turn, Framework};
use crate::caps::{Checked, Gauge, Tripped};
use crate::config::B2buaConfig;
use crate::effects::HandlerResult;
use crate::owners::Owners;
use crate::rules::force_terminal_actions;
use crate::rules::lifecycle_delivery::TurnStart;
use crate::rules::{ActionExecutor, RuleCall, RuleContext};
use crate::turn_notes::TurnNotes;
use crate::turn_scope::TurnScope;

/// A limit on what a call takes in its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowCap {
    Messages,
    Events,
}

impl WindowCap {
    /// The `Reason` of the BYEs that end a call past this limit (RFC 3326 §2).
    fn reason(self) -> &'static str {
        match self {
            Self::Messages => "SIP;cause=503;text=\"message-cap-exceeded\"",
            Self::Events => "SIP;cause=503;text=\"event-cap-exceeded\"",
        }
    }

    /// The CDR event reason of a call going away that this limit ends.
    fn cdr_reason(self) -> &'static str {
        match self {
            Self::Messages => "message-cap-teardown",
            Self::Events => "event-cap-teardown",
        }
    }

    fn cause(self) -> TerminationCause {
        match self {
            Self::Messages => TerminationCause::MessageCap,
            Self::Events => TerminationCause::EventCap,
        }
    }
}

/// What a call took in one window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub messages: u64,
    pub events: u64,
}

impl Window {
    /// `call`'s window as it stands.
    pub fn of(call: &Call) -> Self {
        let counted = |n: Option<i64>| n.and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
        Self { messages: counted(call.message_count), events: counted(call.event_count) }
    }
}

/// Count `event` in `call`'s window, a SIP message in both its counts and any
/// other event in its events alone; the limit of `config` the call, not yet
/// ended, is then past, if any. A CANCEL the transaction layer matched is a
/// message as any other. A keepalive fire closes the window, reported on `notes`, and is
/// the first event of the next: a limit is a rate, which a healthy call of any
/// length stays under.
pub fn count(
    config: &B2buaConfig,
    call: &mut Call,
    event: &CallEvent,
    notes: &mut TurnNotes,
) -> Option<WindowCap> {
    if fired(event, &TimerType::Keepalive) {
        notes.window_closed(Window::of(call));
        call.message_count = Some(0);
        call.event_count = Some(0);
    }
    if matches!(event, CallEvent::Sip { .. } | CallEvent::Cancelled { .. }) {
        call.message_count = Some(one_more(call.message_count));
    }
    count_own(config, call)
}

/// Count on `call` one event of the stack's own; the limit of `config` the
/// call, not yet ended, is then past, if any.
pub fn count_own(config: &B2buaConfig, call: &mut Call) -> Option<WindowCap> {
    call.event_count = Some(one_more(call.event_count));
    past_cap(config, call)
}

fn one_more(count: Option<i64>) -> i64 {
    count.unwrap_or(0).saturating_add(1)
}

/// The limit of `config` the window of `call`, not yet ended, is past, doubled
/// on a call going away: the messages' where it is past both. Read again on the
/// call a turn leaves, it spares the teardown that turn began.
pub fn past_cap(config: &B2buaConfig, call: &Call) -> Option<WindowCap> {
    let Window { messages, events } = Window::of(call);
    let allowance: u64 = match call.state {
        CallModelState::Active => 1,
        CallModelState::Terminating => 2,
        CallModelState::Terminated => return None,
    };
    if messages > config.max_messages_per_call.saturating_mul(allowance) {
        return Some(WindowCap::Messages);
    }
    (events > config.max_events_per_call.saturating_mul(allowance)).then_some(WindowCap::Events)
}

/// The end of a turn the framework served itself, no rule having read its
/// event: `result`, its outcome on `before`, enforced, and the call ended
/// behind it when the turn took it past a limit (`passed`) and left it so.
pub(super) fn served(
    fw: &Framework<'_>,
    before: &Call,
    result: HandlerResult,
    passed: Option<WindowCap>,
    exec: &mut ActionExecutor,
) -> HandlerResult {
    let result = enforced(fw, before, result, exec.now_ms, &mut exec.turn.notes);
    match passed.and_then(|_| past_cap(fw.config, &result.call)) {
        Some(cap) => tear_down_on_own_event(fw, exec, result, cap),
        None => result,
    }
}

/// The topic of the event [`tear_down_on_own_event`] runs on. No rule matches
/// it.
const RUNAWAY_TOPIC: &str = "runaway-teardown";

/// The turn that tears `call` down past `cap`, held to the per-call caps as
/// [`super::rule_chain_turn`] is.
pub fn runaway_turn(
    fw: &Framework<'_>,
    call: Call,
    cap: WindowCap,
    owners: &Owners,
    now_ms: i64,
    turn: &mut TurnScope,
) -> Result<HandlerResult, Tripped> {
    let checked = Checked::of(&call, &own_event(&call));
    let gauge = Gauge::of(&call);
    let mut exec = ActionExecutor { config: fw.config, owners, turn, now_ms };
    let result = tear_down_on_own_event(fw, &mut exec, HandlerResult::new(call), cap);
    crate::caps::hold(&fw.config.caps, &gauge, checked, turn, result)
}

/// The event of the stack's own a runaway `call` is torn down on.
fn own_event(call: &Call) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call.call_ref.clone(),
        topic: RUNAWAY_TOPIC.to_string(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// Tear down past `cap` the call `result` leaves, on an event of the stack's
/// own: no peer asked for this teardown, so the message that took the call
/// past its limit lends nothing to the BYE or CANCEL it sends (RFC 3261
/// §8.1.1, RFC 3326 §2).
fn tear_down_on_own_event(
    fw: &Framework<'_>,
    exec: &mut ActionExecutor,
    result: HandlerResult,
    cap: WindowCap,
) -> HandlerResult {
    let call = result.call.clone();
    let (event, start) = (own_event(&call), TurnStart::of(&call));
    let ctx = RuleContext {
        call: RuleCall::new(&call),
        call_ref: &call.call_ref,
        event: &event,
        source_leg_id: &call.a_leg.leg_id,
        direction: Direction::FromA,
        now_ms: exec.now_ms,
        config: fw.config,
        discharged: None,
        resolved: &call::helpers::UNRESOLVED,
    };
    let result = tear_down_runaway(fw, exec, result, &ctx, cap);
    settle_turn(fw, &start, result, exec, ctx.now_ms)
}

/// Tear the runaway call `result` leaves down past `cap`, `turn` being the
/// context the rules read. Per-leg BYE/CANCEL, dialog-tag ownership and the safety-timer
/// contract apply exactly as a rule-driven termination would, and the turn
/// closes with the terminal invariants as a rule-driven termination does: a
/// call whose legs are all resolved here is `Terminated` — CDR written,
/// limiter released, removed — in this turn. The RFC 3326 cause rides the
/// reason (it must start with "SIP"). The caller's 503 is the stack's own
/// refusal: it carries nothing of a failed peer, also in the turn that folds
/// a `/call/failure` consult (ADR-0017 X2). A call already going away sends
/// its teardown once: past twice a limit it is forced terminal, what it held to
/// send leaving first ([`force_terminal_actions`]).
pub(super) fn tear_down_runaway(
    fw: &Framework<'_>,
    exec: &mut ActionExecutor,
    mut result: HandlerResult,
    turn: &RuleContext<'_>,
    cap: WindowCap,
) -> HandlerResult {
    let cap_ctx = RuleContext {
        call: RuleCall::new(&result.call),
        call_ref: turn.call_ref,
        event: turn.event,
        source_leg_id: turn.source_leg_id,
        direction: turn.direction,
        now_ms: turn.now_ms,
        config: turn.config,
        discharged: turn.discharged,
        resolved: turn.resolved,
    };
    // An UNANSWERED a-leg (still trying/early) has no final response yet:
    // `begin_termination` assumes the firing *rule* already replied (as
    // `setup-timeout` does via RespondToALeg) and so only settles the leg's
    // disposition. The cap fires from the router, not a rule, so nobody
    // replied — without this the caller's INVITE hangs until its own
    // Timer B and the limiter slot is held until the ~32 s
    // TerminatingTimeout. Send the 503 cap cause as the caller's final so
    // the INVITE resolves now and the call terminates (decrementing the
    // limiter) immediately. An answered a-leg (confirmed) takes the BYE
    // path inside begin_termination — no response then.
    let mut cap_actions = Vec::new();
    let going_away = result.call.state == CallModelState::Terminating;
    if going_away {
        cap_actions = force_terminal_actions(&cap_ctx, cap.cdr_reason(), cap.cause());
    } else if matches!(result.call.a_leg.state(), LegState::Trying | LegState::Early) {
        cap_actions.push(RuleAction::MergeCallExt { ext: no_failure_image() });
        cap_actions.push(RuleAction::RespondToALeg {
            status: 503,
            reason: "Service Unavailable".into(),
            header_updates: vec![],
            contacts: vec![],
        });
    }
    if !going_away {
        cap_actions.push(RuleAction::BeginTermination {
            reason: Some(cap.reason().into()),
            cause: cap.cause(),
            by_leg: None,
        });
    }
    let before = result.call.clone();
    let ended = exec.execute(&cap_actions, &result.call, &cap_ctx);
    result.call = ended.call;
    result.effects.critical.extend(ended.effects.critical);
    result.effects.outbound.extend(ended.effects.outbound);
    result.effects.soft.extend(ended.effects.soft);
    result.effects.buffered.extend(ended.effects.buffered);
    result.effects.fire_and_forget.extend(ended.effects.fire_and_forget);
    exec.turn.notes.runaway(cap);
    result = crate::rules::invariants::enforce(
        fw.obligations,
        &before,
        crate::rules::invariants::finalize(result),
        turn.now_ms,
        crate::rules::invariants::UnansweredCaller::Answer(&fw.config.minted_final_advertisement),
        &mut exec.turn.notes,
    );
    result
}
