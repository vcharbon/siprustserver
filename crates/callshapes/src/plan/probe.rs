//! The probe a [`Script::Ping`](super::Script::Ping) sends.

use scenario_harness::actor::{GoalStep, PROBE_HEADER};
use sip_message::generators::InDialogMethod;

/// `role`'s `n`th probe: an in-dialog OPTIONS marked with its name.
pub(super) fn probe(role: &str, n: u32) -> GoalStep {
    GoalStep::InDialog {
        method: InDialogMethod::Options,
        content_type: None,
        body: None,
        headers: vec![(PROBE_HEADER.to_string(), format!("{role}-{n}"))],
    }
}
