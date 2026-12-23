//! The actions that write the call's record or its timers, or hand a request
//! to a service or the limiter, with no SIP leaving: the record half of the
//! dispatch table ([`super::dispatch`]).

use call::helpers::{add_cdr_event, deactivate_rule, mark_decision, merge_leg, split_leg, Scope};
use call::{Call, CdrEvent};

use crate::core_slot::is_core_slot;
use crate::effects::{CriticalStateEffect, HandlerEffects};
use b2bua_sdk::glare_wait::glare_wait_ms;
use b2bua_sdk::model::RuleAction;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Apply `action`, one of the record writes [`Self::apply`] hands here;
    /// any other action is `apply`'s own. A `MergeCallExt` leaves every core
    /// slot of the call's ext ([`crate::core_slot`]), which no rule writes.
    pub(super) fn write_record(
        &mut self,
        action: &RuleAction,
        call: &mut Call,
        fx: &mut HandlerEffects,
    ) {
        match action {
            RuleAction::Merge { leg_a, leg_b } => {
                merge_leg(call, leg_a.clone(), leg_b.clone());
            }
            RuleAction::Split { leg_id } => {
                split_leg(call, leg_id);
            }
            RuleAction::ScheduleTimer { key, delay } => {
                if key.timer_type.is_framework_only() {
                    let detail = format!("a rule armed {key:?}; the arm is dropped");
                    self.turn.notes.defect(crate::turn_notes::FRAMEWORK_TIMER, detail, call);
                    return;
                }
                self.schedule(call, fx, key.clone(), delay.as_millis());
            }
            RuleAction::ScheduleGlareWait { key, band } => {
                if key.timer_type.is_framework_only() {
                    let detail = format!("a rule armed {key:?}; the arm is dropped");
                    self.turn.notes.defect(crate::turn_notes::FRAMEWORK_TIMER, detail, call);
                    return;
                }
                let wait_ms = glare_wait_ms(*band, self.turn.ids.draw());
                self.schedule(call, fx, key.clone(), wait_ms);
            }
            RuleAction::SnoozeTimer(snooze) => {
                let key = snooze.key();
                if key.timer_type.is_framework_only() {
                    let detail = format!("a rule snoozed {key:?}; the snooze is dropped");
                    self.turn.notes.defect(crate::turn_notes::FRAMEWORK_TIMER, detail, call);
                    return;
                }
                self.snooze(call, fx, key.clone(), snooze.delay().as_millis());
            }
            RuleAction::CancelTimer { key } => self.disarm(call, fx, key),
            RuleAction::CancelAllTimers => {
                call.timers.clear();
                fx.critical.push(CriticalStateEffect::CancelAllTimers);
            }
            RuleAction::AddCdrEvent { event_type, leg_id, status_code, reason } => {
                add_cdr_event(
                    call,
                    CdrEvent {
                        event_type: *event_type,
                        timestamp: self.now_ms,
                        leg_id: leg_id.clone(),
                        status_code: *status_code,
                        reason: reason.clone(),
                        decision_ordinal: 0,
                    },
                );
            }
            RuleAction::MarkDecision { kind, leg_id, label } => {
                mark_decision(call, self.now_ms, *kind, leg_id.clone(), label.clone());
            }
            RuleAction::DeactivateRule { rule_id } => {
                deactivate_rule(call, rule_id);
            }
            RuleAction::SetState { machine, to } => {
                // The sole writer of `sm_cursors` (ADR-0016 X4). Transition
                // legality is enforced by the executor against the winning
                // rule's declared edges.
                call.sm_cursors.insert(machine.clone(), to.clone());
            }
            RuleAction::ClearState { machine } => {
                // Machine deactivation (ADR-0016 X9): remove the cursor, returning
                // the machine to dormant — the declarative inverse of `SetState`,
                // realising the transition to the terminal `[*]`. Idempotent.
                // The machine's own timers retire with it.
                call.sm_cursors.remove(machine);
                self.retire(call, fx, Scope::Machine(machine));
            }
            RuleAction::SetPolicyUpdateBody { body } => {
                call.policy_update_body = Some(call::PolicyUpdateBody::Bytes(body.clone()));
            }
            RuleAction::SetPromotePem { state } => {
                call::helpers::set_promote_pem(call, state.clone());
            }
            RuleAction::ReferAsyncHttp { request } => {
                fx.fire_and_forget.push(crate::effects::FireAndForgetEffect::ReferAsyncHttp {
                    call_ref: call.call_ref.clone(),
                    request: request.clone(),
                });
            }
            RuleAction::ServiceHttpRequest {
                correlation_id,
                endpoint,
                method,
                headers,
                body,
                content_type,
                timeout_ms,
            } => {
                fx.fire_and_forget.push(crate::effects::FireAndForgetEffect::ServiceHttpRequest {
                    call_ref: call.call_ref.clone(),
                    correlation_id: correlation_id.clone(),
                    endpoint: endpoint.clone(),
                    method: method.clone(),
                    headers: headers.clone(),
                    body: body.clone(),
                    content_type: content_type.clone(),
                    timeout_ms: timeout_ms.map(|t| t.min(self.config.caps.service_http_timeout_ms)),
                });
            }
            RuleAction::SetTransfer { state } => {
                call::helpers::set_transfer(call, state.clone());
            }
            RuleAction::FailureAsyncHttp { request } => {
                // One change number per admit the failover chain may send.
                let chain = u64::from(crate::consult_budget::FAILURE_CHAIN);
                fx.fire_and_forget.push(crate::effects::FireAndForgetEffect::FailureAsyncHttp {
                    call_ref: call.call_ref.clone(),
                    request: request.clone(),
                    limiter: call.limiter.owe_consult(chain),
                    deadline: None,
                });
            }
            RuleAction::ReleaseAsyncHttp { request } => {
                fx.fire_and_forget.push(crate::effects::FireAndForgetEffect::ReleaseAsyncHttp {
                    call_ref: call.call_ref.clone(),
                    request: request.clone(),
                    limiter: call.limiter.owe_consult(1),
                    deadline: None,
                });
            }
            RuleAction::ReplaceAdmissionSet { correlation_id, entries, moves_call } => {
                let key = call.limiter.key().to_string();
                match call.limiter.replace_set(entries.clone(), *moves_call) {
                    call::Replacement::Send { change, held } => {
                        fx.fire_and_forget.push(
                            crate::effects::FireAndForgetEffect::LimiterAdmit {
                                call_ref: call.call_ref.clone(),
                                correlation_id: correlation_id.clone(),
                                key,
                                change,
                                held,
                                entries: entries.clone(),
                            },
                        );
                    }
                    call::Replacement::NothingToSend { change } => {
                        // The result re-enters as not sent.
                        let result = crate::limiter::report::LimiterAdmitResult {
                            call_ref: call.call_ref.clone(),
                            correlation_id: correlation_id.clone(),
                            report: call::AdmitReport {
                                key,
                                change,
                                entries: entries.clone(),
                                outcome: call::AdmitOutcome::NotSent,
                            },
                        };
                        fx.fire_and_forget.push(crate::effects::FireAndForgetEffect::Reenter(
                            Box::new(result.into_event()),
                        ));
                    }
                }
            }
            RuleAction::SetSubscriptions { events } => {
                // The latest applied (re)route's declaration replaces the set
                // (decision-response parity with `SetFeatures`).
                call.subscriptions = events.clone();
            }
            RuleAction::SetReroute { state } => {
                call::helpers::set_reroute(call, state.clone());
            }
            RuleAction::SetFeatures { features } => {
                // The call-lifetime latch: the standing withheld option tags
                // union into the incoming declaration (`apply_route` parity).
                let mut features = features.clone();
                crate::decision::route_fold::hold_max_duration(&mut features.platform);
                features.latch_call_lifetime(call.features.as_deref());
                fx.buffered.extend(crate::rules::kinds_held::hold(&mut features));
                call.features = Some(Box::new(features));
            }
            RuleAction::SetStatedHeaders { headers } => {
                if let Some(features) = call.features.as_mut() {
                    let mut headers = headers.clone();
                    if let Some(stated) = headers.as_mut() {
                        fx.buffered.extend(crate::rules::kinds_held::hold_stated(stated));
                    }
                    features.stated_headers = headers;
                }
            }
            RuleAction::MergeCallExt { ext } => {
                for (service_id, value) in ext.iter().filter(|(key, _)| !is_core_slot(key)) {
                    let v = (!value.is_null()).then(|| value.clone());
                    call::helpers::set_call_ext(call, service_id, v);
                }
            }
            _ => {}
        }
    }
}
