//! What the harness orders of the batch on its stdin beside the cells it
//! places and the injects it answers.

use serde::Deserialize;

/// One order line.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Order {
    /// The cells named by run-spec, every running one where `specs` is absent,
    /// stop their scripts and end their calls.
    Hangup { specs: Option<Vec<String>> },
    /// The batch's gates, read now over the cells placed since they last ran;
    /// the answer echoes `ask`. Asked while no cell runs.
    Gates { ask: u64 },
}

impl Order {
    /// The order the JSON line `line` gives; `None` where it states neither, an
    /// inject's answer; the error of one whose fields do not decode.
    pub fn of(line: &str) -> Option<Result<Order, serde_json::Error>> {
        let stated: serde_json::Value = serde_json::from_str(line).ok()?;
        let order = ["hangup", "gates"].iter().any(|kind| stated.get(kind).is_some());
        order.then(|| serde_json::from_value(stated))
    }
}
