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
    if let (Some(record), Some(log)) = (record.as_mut(), &sink.connections) {
        record["messages_at_ms"] = json!(wire.crossed_at_ms);
        record["connections_ended"] =
            json!(log.ended(wire.started_at_ms.unwrap_or(ended_at_ms), ended_at_ms));
    }
    match &record {
        Some(record) => sink.write(record.clone()),
        None => sink.generator_failure(shape, "no_invite"),
    }
    record
}
