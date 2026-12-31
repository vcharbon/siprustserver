//! The `deviations` block held to the flow it applies to (§11).

use std::collections::BTreeMap;

use pivot_schema::placement::Leg;

use super::{Compiler, PlanError};

impl Compiler {
    /// Deviation targets and payloads (§11). `kind` stays open — an unknown kind
    /// COMPILES, so lint and the run bundle can name it; executing one is what
    /// [`crate::deviation`] refuses.
    pub(super) fn check_deviations(&mut self, legs: &BTreeMap<String, Leg>) {
        let deviations = self.document.deviations.clone();
        for d in &deviations {
            if d.step.is_none() && d.leg.is_none() {
                self.errors.push(PlanError::DeviationTargetsNothing {
                    deviation: d.id.clone(),
                    kind: d.kind.clone(),
                });
            }
            if let Some(leg) = &d.leg {
                if !legs.contains_key(leg) {
                    self.errors.push(PlanError::UnknownReference {
                        site: format!("deviation {:?} leg", d.id),
                        reference: leg.clone(),
                    });
                }
            }
            if let Some(step) = &d.step {
                if !self.node_ids.contains(step) {
                    self.errors.push(PlanError::UnknownReference {
                        site: format!("deviation {:?} step", d.id),
                        reference: step.clone(),
                    });
                }
            }
            match d.kind.as_str() {
                "cseq-override" if d.value.is_none() => {
                    self.errors.push(PlanError::DeviationMissingPayload {
                        deviation: d.id.clone(),
                        kind: d.kind.clone(),
                        missing: "value".into(),
                    });
                }
                "suppress-auto" => match &d.step {
                    None => self.errors.push(PlanError::DeviationMissingPayload {
                        deviation: d.id.clone(),
                        kind: d.kind.clone(),
                        missing: "step".into(),
                    }),
                    Some(step) => {
                        if self.steps.get(step).is_some_and(|s| !s.auto) {
                            self.errors.push(PlanError::SuppressesScriptedStep {
                                deviation: d.id.clone(),
                                step: step.clone(),
                            });
                        }
                    }
                },
                "verbatim-emission" | "raw-order" if d.preserve.is_empty() => {
                    self.errors.push(PlanError::DeviationMissingPayload {
                        deviation: d.id.clone(),
                        kind: d.kind.clone(),
                        missing: "preserve".into(),
                    });
                }
                "malformed-header" if d.header.is_none() => {
                    self.errors.push(PlanError::DeviationMissingPayload {
                        deviation: d.id.clone(),
                        kind: d.kind.clone(),
                        missing: "header".into(),
                    });
                }
                _ => {}
            }
            for misuse in pivot_schema::as_sent::misuses(&self.document, d) {
                self.errors.push(PlanError::DeviationMisused {
                    deviation: d.id.clone(),
                    kind: d.kind.clone(),
                    detail: misuse.message,
                });
            }
        }
    }
}
