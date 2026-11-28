//! Callflow-service engine glue (ADR-0016) — the composition + init-seeding
//! helpers that wire a service's declared rules and `init` seeds through the
//! executor.
//!
//! The *authoring* surface — the [`define_service!`](b2bua_sdk::define_service) /
//! [`sm_rule!`](b2bua_sdk::sm_rule) macros and the registry types [`ServiceSeed`] /
//! [`ServiceDef`] — lives in the public Rule SDK (`b2bua-sdk`), so an out-of-tree
//! service crate has no dependency on `b2bua`. The glue below needs the engine
//! ([`ActionExecutor`], [`HandlerResult`]) and is re-exported through
//! `crate::rules`.

use call::{CallModelState, MachineId};

use crate::effects::HandlerResult;
use b2bua_sdk::event::CallEvent;

use super::actions::ActionExecutor;
use b2bua_sdk::model::{RouteAnswer, RuleCall, RuleContext};

// Re-export the authoring registry types so `crate::rules::{ServiceDef,
// ServiceSeed}` and the macros' `$crate::rules::…` references resolve identically
// whether the rule was authored in-tree or out-of-crate.
use b2bua_sdk::model::RuleDefinition;
pub use b2bua_sdk::service::{ServiceDef, ServiceSeed, Terminal};

/// The engine's rule list: every service's state-gated rules (SERVICE_LAYER,
/// ranked above core) followed by the `core` defaults. With an empty service
/// list this is exactly `core` — composition is behaviour-preserving.
pub fn compose_rules(services: &[ServiceDef], core: Vec<RuleDefinition>) -> Vec<RuleDefinition> {
    let mut rules = Vec::new();
    for def in services {
        rules.extend((def.rules)());
    }
    rules.extend(core);
    rules
}

/// Run every service's `init` once at call setup and fold the returned seeds —
/// cursor + data backing + initial actions — through the normal executor/effects
/// pipeline (ADR-0016 X8). Each `init` reads `route`, the routing answer the
/// setup applied ([`RuleCall::setup_route`]). The cursor is keyed by the service
/// id (== machine id). A dormant service (`init` → `None`) is skipped. A seed
/// that ends the call (a refused `CreateLeg`) ends the seeding: no later service
/// is seeded on a terminating call. A seed's data backing and its configured
/// part leave every core slot of the call's ext (a key named with
/// [`b2bua_sdk::service::CORE_SLOT_PREFIX`]) as it was, whatever the
/// service's id. With an empty service list this returns `result` unchanged.
pub fn seed_services(
    mut result: HandlerResult,
    route: Option<&RouteAnswer>,
    services: &[ServiceDef],
    exec: &mut ActionExecutor,
    setup_event: &CallEvent,
    source_leg_id: &str,
    direction: call::Direction,
) -> HandlerResult {
    for def in services {
        if matches!(result.call.state, CallModelState::Terminating | CallModelState::Terminated) {
            break;
        }
        let view = match route {
            Some(route) => RuleCall::at_setup(&result.call, route),
            None => RuleCall::new(&result.call),
        };
        let Some(seed) = (def.init)(&view) else {
            continue;
        };
        // 1) seed the cursor (the service id is its machine id),
        result.call.sm_cursors.insert(MachineId::new(def.id), seed.initial_state);
        // 2) install the data backing, then the part stated from the config,
        let mut actions = seed.actions;
        let (data_write, configured) = (seed.data_write, seed.configured);
        crate::core_slot::guarded_from(&mut result.call, |call| {
            data_write(call);
            if let Some(configured) = configured {
                actions.extend(configured(exec.config, call));
            }
        });
        // 3) fold the initial actions through the executor (no back-door write).
        if !actions.is_empty() {
            let sub = {
                let ctx = RuleContext {
                    call: RuleCall::new(&result.call),
                    call_ref: &result.call.call_ref,
                    event: setup_event,
                    source_leg_id,
                    direction,
                    now_ms: exec.now_ms,
                    config: exec.config,
                    discharged: None,
                    resolved: &call::helpers::UNRESOLVED,
                };
                exec.execute(&actions, &result.call, &ctx)
            };
            result.call = sub.call;
            result.effects.extend(sub.effects);
        }
    }
    result
}
