//! Rule selection ([`pick_ranked`]) + execution. First handler returning
//! `Some` wins; its actions run through the [`ActionExecutor`], then
//! termination is finalized + invariants
//! enforced. The turn's lifecycle events reach the active services after
//! the claim (`super::lifecycle_delivery`). No candidate → the default
//! handler.
//! Selection gates on the call's lifecycle too: a call already going away
//! makes no forward progress on its own clock, so an asynchronous trigger
//! reaches only its teardown rules there (`RuleDefinition::teardown`) and
//! every other candidate is absorbed and counted.

use lookup_map::LookupSet;

use call::{Call, CallModelState, TimerKey};

use crate::effects::{BufferedObservabilityEffect, HandlerEffects, HandlerResult};
use crate::obligations::ObligationSet;
use crate::turn_notes::TurnNotes;

use super::actions::ActionExecutor;
use super::invariants;
use b2bua_sdk::model::{
    Effect, EffectKind, RuleAction, RuleContext, RuleDefinition, RuleHandleResult,
};

/// A machine-bound rule (ADR-0016 X1) is a candidate only when its owner
/// machine's cursor is one of its `active_states`. A machine-less core rule is
/// always a candidate (an unseeded machine keeps its rules dormant — selection
/// costs a vanilla call nothing).
pub(super) fn machine_active(r: &RuleDefinition, call: &Call) -> bool {
    match &r.machine {
        None => true,
        Some(m) => call.sm_cursors.get(m).is_some_and(|cursor| r.active_states.contains(cursor)),
    }
}

/// The going-away gate: an asynchronous trigger on a `Terminating` /
/// `Terminated` call reaches only teardown rules. Every other rule that would
/// have matched is absorbed — the call makes no forward progress on its own
/// clock (no failover consult, no fresh leg, no final on a transaction that
/// already carries one) — and named in `absorbed` so the fire is counted.
fn going_away_gate(r: &RuleDefinition, call: &Call, ctx: &RuleContext) -> bool {
    r.teardown
        || !ctx.event.is_asynchronous_trigger()
        || !matches!(call.state, CallModelState::Terminating | CallModelState::Terminated)
}

/// What selection found for one event: the ranked candidates, and the rules
/// the going-away gate absorbed (ids, in registration order).
struct Selection<'a> {
    ranked: Vec<&'a RuleDefinition>,
    absorbed: Vec<&'static str>,
}

/// Filter rules by columns + filter predicate, apply the going-away gate,
/// drop overridden rules, and sort by layer (desc) then registration order
/// (asc, stable). The gate runs before overrides, so an absorbed rule
/// displaces nothing: the teardown rule it would have overridden still runs.
/// `call` is the authoritative full struct (machine gating reads
/// `sm_cursors`); rules themselves see only the narrow `ctx.call` view
/// (ADR-0020 X8).
fn select<'a>(rules: &'a [RuleDefinition], call: &Call, ctx: &RuleContext) -> Selection<'a> {
    let mut absorbed = Vec::new();
    let mut candidates: Vec<(usize, &RuleDefinition)> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.matcher.accepts_columns(ctx)
                && machine_active(r, call)
                && r.matcher.filter.is_none_or(|f| f(ctx))
        })
        .filter(|(_, r)| {
            let admitted = going_away_gate(r, call, ctx);
            if !admitted {
                absorbed.push(r.id);
            }
            admitted
        })
        .collect();

    let overridden: LookupSet<&str> =
        candidates.iter().flat_map(|(_, r)| r.overrides.iter().copied()).collect();
    candidates.retain(|(_, r)| !overridden.contains(r.id));

    candidates.sort_by(|a, b| b.1.layer.cmp(&a.1.layer).then(a.0.cmp(&b.0)));
    Selection { ranked: candidates.into_iter().map(|(_, r)| r).collect(), absorbed }
}

/// The ranked candidates for `ctx` on `call` (see `select`).
pub fn pick_ranked<'a>(
    rules: &'a [RuleDefinition],
    call: &Call,
    ctx: &RuleContext,
) -> Vec<&'a RuleDefinition> {
    select(rules, call, ctx).ranked
}

/// Run the rule chain for `ctx` over the authoritative `call`. The first
/// matching rule that returns `Some` handles the event. No candidate → the
/// call unchanged. A fire the going-away gate absorbed is counted either way.
pub fn execute_rules(
    rules: &[RuleDefinition],
    call: &Call,
    ctx: &RuleContext,
    exec: &mut ActionExecutor,
    obligations: &ObligationSet,
) -> HandlerResult {
    let selection = select(rules, call, ctx);
    if let Some(handled) = first_handling(&selection, call, ctx, exec, obligations) {
        return handled;
    }
    let mut result = HandlerResult::new(call.clone());
    note_absorbed(&mut result.effects, call, ctx, &selection.absorbed);
    result
}

/// Run the evidence stage, then the rule chain: a message only a lost write
/// explains is the evidence rules' alone (ADR-0055 §4), read before any rule
/// of `rules` can see it. `copy_served` — another owner served the call — and
/// whether another process dialled the source leg are the stage's own inputs;
/// no rule of the chain reads them.
pub fn execute_turn(
    rules: &[RuleDefinition],
    call: &Call,
    ctx: &RuleContext,
    copy_served: bool,
    exec: &mut ActionExecutor,
    obligations: &ObligationSet,
) -> HandlerResult {
    let elsewhere = ctx.source_leg().is_some_and(|leg| exec.owners.dialled_elsewhere(leg));
    let evidence = crate::rules::evidence::evidence_rules(copy_served, elsewhere);
    let selection = select(&evidence, call, ctx);
    if let Some(handled) = first_handling(&selection, call, ctx, exec, obligations) {
        return handled;
    }
    execute_rules(rules, call, ctx, exec, obligations)
}

/// The turn of the first ranked rule of `selection` that handles the event,
/// or `None` when none does.
fn first_handling(
    selection: &Selection,
    call: &Call,
    ctx: &RuleContext,
    exec: &mut ActionExecutor,
    obligations: &ObligationSet,
) -> Option<HandlerResult> {
    for &rule in &selection.ranked {
        let Some(outcome) = (rule.handle)(ctx) else {
            continue;
        };
        exec.turn.handled_by = Some(rule.id);
        if outcome.unrecoverable {
            let why = format!("read by rule {}", rule.id);
            crate::rules::relay::note_unrebuilt(call, &mut exec.turn.notes, &why);
            return Some(HandlerResult::new(call.clone()));
        }
        let before = call;
        report_diagnostics(rule, call, &outcome);
        check_declared_effects(rule, &outcome.actions, call, &mut exec.turn.notes);
        exec.turn.rule = Some(rule.id);
        let mut result = exec.execute(&outcome.actions, call, ctx);
        if let Some(req) = ctx.request() {
            let relayed = &result.effects.outbound;
            crate::anchor::callee_requested(&mut result.call, ctx.source_leg_id, req, relayed);
        }
        exec.turn.rule = None;
        // The rule's OWN cursor move is checked against what the rule
        // produced — the projections, the terminal fold below and the
        // machine deactivation termination performs belong to the engine,
        // not to the rule that triggered them.
        let torn_down = before.state != result.call.state
            && matches!(
                result.call.state,
                CallModelState::Terminating | CallModelState::Terminated
            );
        let after = &result.call.sm_cursors;
        check_declared_transition(rule, before, after, torn_down, &mut exec.turn.notes);
        let result = invariants::finalize(result);
        let mut enforced = invariants::enforce(
            obligations,
            before,
            result,
            exec.now_ms,
            invariants::UnansweredCaller::Answer(&exec.config.minted_final_advertisement),
            &mut exec.turn.notes,
        );
        // Recorded from the FINAL call, so the trace carries what finalize
        // and enforce synthesized too — the ADR-0022 unanswered-a-leg 503
        // otherwise shows on a traced call as a `sip.out` with no matching
        // `call.transition`.
        record_transitions(rule, before, &enforced.call, exec.now_ms, &mut exec.turn.notes);
        note_absorbed(&mut enforced.effects, call, ctx, &selection.absorbed);
        return Some(enforced);
    }
    None
}

/// Count a fire the going-away gate absorbed: one effect per turn, naming
/// the event and the highest-registered rule it kept from running (the
/// router counts it as `going_away_absorbed`). Nothing when the gate absorbed
/// nothing.
fn note_absorbed(
    fx: &mut HandlerEffects,
    call: &Call,
    ctx: &RuleContext,
    absorbed: &[&'static str],
) {
    let Some(rule) = absorbed.first() else {
        return;
    };
    tracing::debug!(
        call_ref = %call.call_ref,
        event = ctx.event.kind(),
        rules = ?absorbed,
        "asynchronous trigger absorbed on a going-away call"
    );
    fx.buffered
        .push(BufferedObservabilityEffect::GoingAwayAbsorbed { event: ctx.event.kind(), rule });
}

/// Report the inputs the winning rule refused to read. This is the engine end
/// of the rule SDK's diagnostic seam: a rule that cannot read
/// an input says so here and emits its own refusal, instead of choosing between
/// silence and acting as if the input were fine. The diagnostic itself produces
/// no wire traffic — the rule's actions do.
fn report_diagnostics(rule: &RuleDefinition, call: &Call, outcome: &RuleHandleResult) {
    for d in &outcome.diagnostics {
        tracing::warn!(call_ref = %call.call_ref, rule = %rule.id, detail = %d, "rule refused an input");
    }
}

/// Record what the winning rule's turn did on a traced call (ADR-0026): which
/// rule handled the event, every state-machine cursor the turn moved, and the
/// call's own lifecycle transition. `after` is the call as the turn LEAVES it —
/// invariant finalization and enforcement included — so a transition those
/// layers synthesize reaches the trace attributed to the turn that caused it.
/// Guarded — an unsampled call reads one `Option<bool>` and returns, evaluating
/// no format argument.
fn record_transitions(
    rule: &RuleDefinition,
    before: &Call,
    after: &Call,
    now_ms: i64,
    notes: &mut TurnNotes,
) {
    if !crate::turn_notes::sampled(after) {
        return;
    }
    notes.trace(after, "rule.fired", now_ms, || rule.id.to_string());
    record_cursor_moves(rule, before, after, now_ms, notes);
    if before.state != after.state {
        let (from, to) = (before.state, after.state);
        notes.trace(after, "call.transition", now_ms, || format!("{from:?} -> {to:?}"));
    }
}

/// Record on a traced call every state-machine cursor `rule`'s turn moved
/// between `before` and `after`, a claim's or a lifecycle delivery's alike
/// (ADR-0026). Guarded like [`record_transitions`].
pub(super) fn record_cursor_moves(
    rule: &RuleDefinition,
    before: &Call,
    after: &Call,
    now_ms: i64,
    notes: &mut TurnNotes,
) {
    if !crate::turn_notes::sampled(after) {
        return;
    }
    let mut moved = |machine: &call::MachineId, from: &str, to: &str| {
        notes.trace(after, "rule.transition", now_ms, || {
            format!("{} {}: {from} -> {to}", rule.id, machine.as_str())
        });
    };
    for (machine, to) in &after.sm_cursors {
        if before.sm_cursors.get(machine) != Some(to) {
            let from = before.sm_cursors.get(machine).map(call::StateLabel::as_str).unwrap_or("");
            moved(machine, from, to.as_str());
        }
    }
    // A removed cursor is machine deactivation (`ClearState`, ADR-0016 X9).
    for (machine, from) in &before.sm_cursors {
        if !after.sm_cursors.contains_key(machine) {
            moved(machine, from.as_str(), "terminal");
        }
    }
}

/// Hold any cursor move the winning rule caused on its **own** machine to a
/// declared `(from, to)` edge (ADR-0016 X1), which keeps the generated diagram
/// exhaustive: an undeclared one is noted as a defect on `call`, and the turn
/// goes on. `torn_down`: the turn moved the call into
/// `Terminating`/`Terminated`, so a cursor that vanished is the engine's
/// deactivation of every machine, not a move of the rule's own.
pub(super) fn check_declared_transition(
    rule: &RuleDefinition,
    call: &Call,
    after: &std::collections::BTreeMap<call::MachineId, call::StateLabel>,
    torn_down: bool,
    notes: &mut TurnNotes,
) {
    let Some(machine) = rule.machine.as_ref() else {
        return;
    };
    let from = call.sm_cursors.get(machine);
    let to = after.get(machine);
    if from == to {
        return; // no move (or the rule SetState'd to the same label).
    }
    // A machine-bound rule only fires from a seeded cursor (the `machine_active`
    // gate), so `from` is always present here. A removed cursor (`to` absent) is
    // machine **deactivation** (`ClearState`) — legal iff the rule declared a
    // transition to the `terminal` sentinel from `f` (ADR-0016 X9) — or the
    // engine's, when this turn began the teardown.
    let declared = match (from, to) {
        (Some(f), Some(t)) => rule.transitions.iter().any(|(df, dt)| df == f && dt == t),
        (Some(_), None) if torn_down => true,
        (Some(f), None) => rule.transitions.iter().any(|(df, dt)| df == f && dt.is_terminal()),
        _ => false,
    };
    if !declared {
        let detail = format!(
            "rule '{}' caused an undeclared transition on machine '{}': {:?} -> {:?} \
             (declare it in the rule's `transitions`)",
            rule.id,
            machine.as_str(),
            from.map(call::StateLabel::as_str),
            to.map(call::StateLabel::as_str),
        );
        notes.defect(crate::turn_notes::UNDECLARED_TRANSITION, detail, call);
    }
}

/// Hold every **tracked** side effect a machine-bound rule emits to its
/// declared `effects` (ADR-0016 X9). The check is **by category**
/// ([`EffectKind`]), so a handler targeting a dynamically-named leg still
/// satisfies a `LegMessage` declaration; cursor moves (`SetState`/`ClearState`)
/// and bookkeeping are auto-allowed (`EffectKind::is_tracked` is false). A
/// timer the rule arms or cancels is held to its declared `GuardTimer`s by type
/// and scope kind ([`declares_timer`]). Core (machine-less) rules declare no
/// effects and are not checked. An undeclared one is noted as a defect on
/// `call`, and the turn goes on. Mirrors [`check_declared_transition`].
pub(super) fn check_declared_effects(
    rule: &RuleDefinition,
    emitted: &[RuleAction],
    call: &Call,
    notes: &mut TurnNotes,
) {
    if rule.machine.is_none() {
        return;
    }
    let declared: LookupSet<EffectKind> = rule.effects.iter().map(|e| e.kind()).collect();
    for action in emitted {
        let kind = action.effect_kind();
        let undeclared = if kind.is_tracked() && !declared.contains(&kind) {
            Some(format!("{kind:?}"))
        } else {
            match action {
                RuleAction::ScheduleTimer { key, .. }
                | RuleAction::ScheduleGlareWait { key, .. }
                | RuleAction::CancelTimer { key }
                    if !declares_timer(rule, key) =>
                {
                    Some(format!("timer {key:?}"))
                }
                RuleAction::SnoozeTimer(snooze) if !declares_timer(rule, snooze.key()) => {
                    Some(format!("timer {:?}", snooze.key()))
                }
                _ => None,
            }
        };
        let Some(what) = undeclared else { continue };
        let detail = format!(
            "rule '{}' emitted an undeclared {what} side effect \
             (declare it in the rule's `effects`)",
            rule.id,
        );
        notes.defect(crate::turn_notes::UNDECLARED_EFFECT, detail, call);
    }
}

/// Whether `rule` declares a `GuardTimer` naming `key`: the same timer type
/// (a service timer by its owning service and its key) under the same kind
/// of scope.
fn declares_timer(rule: &RuleDefinition, key: &TimerKey) -> bool {
    rule.effects.iter().any(|e| match e {
        Effect::GuardTimer { timer, scope, .. } => {
            *timer == key.timer_type && *scope == key.scope.kind()
        }
        _ => false,
    })
}
