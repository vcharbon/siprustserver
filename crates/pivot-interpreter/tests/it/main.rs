//! Every `pivot-interpreter` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=pivot-interpreter) & binary(it)' <module>::`.

mod as_sent;
mod as_sent_bench;
mod as_sent_beside;
mod as_sent_books;
mod as_sent_cancel;
mod as_sent_lane_headers;
mod bound_address;
mod crossing_final;
mod document_faults;
mod foreign_dialog;
mod given_up;
mod hung_up;
mod hung_up_silent;
mod lane_events;
mod mscml_echo;
mod over_connections;
mod plan_compilation;
mod recording_bytes;
mod refused_prack;
mod relayed_reack;
mod relayed_refusal;
mod relayed_refusal_bounds;
mod repeated_answer;
mod request_copies;
mod rerouted_cut;
mod run_ladder;
mod sent_once;
mod system_by_hand;
mod two_sided;
