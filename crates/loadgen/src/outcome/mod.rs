//! Per-call outcome records (`call-outcome.v1`): one record for each call
//! loadgen placed, written when the call is done whatever path it took, stating
//! what the caller (and each callee leg loadgen played) saw on the wire. A call
//! never placed writes no record; it is counted per stream as not placed.
//!
//! - `wire` — the facts, from the call's mux wire tap.
//! - `record` — the record, from the facts and loadgen's own result.
//! - `sink` — the file, the VictoriaLogs push and the counters.
//! - `messages` — the optional per-datagram log beside the records.
//! - `whole` — that log's whole form, each datagram's bytes.

pub mod messages;
pub mod record;
pub mod sink;
pub mod whole;
pub mod wire;

pub use messages::MessageLog;
pub use record::{build, Produced, RecordMeta};
pub use sink::{LogsTarget, OutcomeSink};
pub use wire::{CallWire, WireFacts};

use serde_json::json;

use crate::class::CallOutcome;

/// The role that places the call.
const CALLER: &str = "alice";

/// Write the record of a call that ran into `sink`, and return it; a call
/// whose scenario sent no INVITE wrote none, a generator failure.
pub fn write_call(
    sink: &OutcomeSink,
    shape: &str,
    wire: &WireFacts,
    outcome: &CallOutcome,
    ended_at_ms: i64,
    produced: &Produced<'_>,
) -> Option<serde_json::Value> {
    let meta = RecordMeta { run: &sink.run, source: &sink.source, stream: &sink.stream, shape };
    let mut record = build(&meta, wire, outcome, ended_at_ms, produced);
    if let (Some(record), Some(connections)) = (record.as_mut(), &sink.connections) {
        let took_part = |role: &str| role == CALLER || wire.legs.iter().any(|leg| leg.role == role);
        let since = wire.started_at_ms.unwrap_or(ended_at_ms);
        record["messages_at_ms"] = json!(wire.crossed_at_ms);
        record["connections_ended"] = json!(connections.ended(took_part, since, ended_at_ms));
    }
    match &record {
        Some(record) => sink.write(record.clone()),
        None => sink.generator_failure(shape, "no_invite"),
    }
    record
}
