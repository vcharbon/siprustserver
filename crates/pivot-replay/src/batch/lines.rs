//! The batch's protocol lines on stdout, one JSON object each: `ready`,
//! `calls`, `settled`, `cell`, `inject`, `gates` and `end`. A product pins every shape it writes
//! beside its crate, where its batch client's suite decodes the same file.

use pivot_interpreter::InjectRequest;
use serde::Serialize;

use super::End;
use crate::lanes::call_state::CallState;

/// One cell's line on the batch's stdout.
#[derive(Debug, Serialize)]
pub struct CellLine {
    /// The run-spec path as it came in.
    pub spec: String,
    /// The `replay <run-spec>` exit vocabulary.
    pub exit: i32,
    /// The summary a `replay <run-spec>` prints, or why the cell produced none.
    pub summary: String,
    /// The lines the cell wrote on stderr (`crate::diag`), its own and no
    /// other cell's.
    pub stderr: String,
}

/// The `ready` line: where the backend double is served (`bl`), the
/// descriptor limit the process runs with, the batch's seed.
pub fn ready_line(backend: &str, nofile: &str, seed: u64) -> serde_json::Value {
    serde_json::json!({ "ready": { "bl": backend, "nofile": nofile, "seed": format!("{seed:016x}") } })
}

/// One cell's line.
pub fn cell_line(line: &CellLine) -> serde_json::Value {
    serde_json::json!({ "cell": line })
}

/// The `calls` line of the cell whose run-spec is `spec`, as its `cell` line
/// names it: how its calls stand from now on.
pub fn calls_line(spec: &str, state: CallState) -> serde_json::Value {
    serde_json::json!({ "calls": { "spec": spec, "state": state } })
}

/// The `settled` line of the cell whose run-spec is `spec`, as its `cell`
/// line names it: its flow settled and its window runs on.
pub fn settled_line(spec: &str) -> serde_json::Value {
    serde_json::json!({ "settled": { "spec": spec } })
}

/// The `inject` line asking the harness to perform `request` for the cell
/// whose run-spec is `spec`, as the cell's line names it, under the batch's
/// own id `ask` its answer echoes; `target` only where the node states one.
pub fn inject_line(ask: &str, spec: &str, request: &InjectRequest) -> serde_json::Value {
    let mut inject = serde_json::json!({
        "ask": ask,
        "spec": spec,
        "node": request.node,
        "action": request.action
    });
    if let Some(target) = &request.target {
        inject["target"] = target.as_str().into();
    }
    serde_json::json!({ "inject": inject })
}

/// The `gates` line answering the harness's ask `ask`: what the `end` line
/// states, over the cells placed since the gates last ran.
pub fn gates_line<R: Serialize>(ask: u64, end: &End<R>) -> serde_json::Value {
    let mut gates = serde_json::json!(end);
    gates["ask"] = ask.into();
    serde_json::json!({ "gates": gates })
}

/// The batch's `end` line.
pub fn end_line<R: Serialize>(end: &End<R>) -> serde_json::Value {
    serde_json::json!({ "end": end })
}
