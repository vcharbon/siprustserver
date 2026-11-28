//! The reporter's record of a finished call: its class and case, its
//! checkpoints and, when its bucket wants one, its sample.

use std::sync::Arc;
use std::time::Duration;

use scenario_harness::CheckNote;

use super::verdict::Audit;
use crate::class::{CallOutcome, ResultClass};
use crate::ctx::CallCtx;
use crate::report::{CallEvidence, RenderedSample};

/// What the record states beside the outcome.
pub(super) struct Classed<'a> {
    /// The call ended on an accepted branch before the audit.
    pub(super) accepted: bool,
    /// The call's span from its start to its handover.
    pub(super) e2e: Duration,
    /// The binding banner of its attached case.
    pub(super) banner: Option<&'a str>,
    pub(super) checks: &'a [CheckNote],
}

/// Record `outcome` of class `class` with the reporter, under its case (the
/// rule, failed check or failed step that keys the sample buckets and the
/// counts). Only a recorded call is a sample: its page states the binding
/// banner and its checks, and a failed one its phase-annotated detail.
pub(super) fn record(outcome: &CallOutcome, class: &ResultClass, a: &Audit<'_>, c: Classed<'_>) {
    let checkpoints = a.ctx.take_checkpoints();
    let case = outcome.case(a.ctx.phases().last().map(|(name, _)| *name));
    let recorded = a.binder.is_recording();
    let sample = match recorded && a.reporter.wants_sample(a.id, class, &case) {
        true => {
            let detail = phase_annotated_detail(outcome.detail(), a.ctx);
            let html =
                a.binder.render_html(a.id, class.is_ok(), c.banner, detail.as_deref(), c.checks);
            html.map(|html| RenderedSample {
                html: Some(Arc::from(html)),
                detail,
                e2e_ms: c.e2e.as_secs_f64() * 1000.0,
            })
        }
        false => None,
    };
    let evidence = CallEvidence { recorded, accepted: c.accepted, sample };
    a.reporter.record(a.id, outcome, &case, c.e2e, &checkpoints, evidence);
}

/// A failed call's one-line `detail` with the call's diagnostic notes (the
/// actor settle barrier's open obligations, say) and its lifecycle phase
/// trail (`connected@1234ms, reinvited@…`), so a sampled failing flow says
/// which phase it reached. `None` (an ok call) stays `None`.
fn phase_annotated_detail(detail: Option<String>, ctx: &CallCtx) -> Option<String> {
    let mut detail = detail?;
    let notes = ctx.notes();
    if !notes.is_empty() {
        detail = format!("{detail} [{}]", notes.join("; "));
    }
    let phases = ctx.phases();
    if phases.is_empty() {
        return Some(detail);
    }
    let start = ctx.start_instant();
    let trail = phases
        .iter()
        .map(|(name, at)| format!("{name}@{}ms", at.saturating_duration_since(start).as_millis()))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{detail} [phases: {trail}]"))
}
