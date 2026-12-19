//! The probe a [`Script::Ping`](super::Script::Ping) sends.

use scenario_harness::actor::{probe_mark, GoalStep};
use sip_message::generators::InDialogMethod;

/// `role`'s `n`th probe: a strict in-dialog OPTIONS marked with its name.
pub(super) fn probe(role: &str, n: u32) -> GoalStep {
    GoalStep::InDialog {
        method: InDialogMethod::Options,
        content_type: None,
        body: None,
        headers: vec![probe_mark(&format!("{role}-{n}"), true)],
    }
}
