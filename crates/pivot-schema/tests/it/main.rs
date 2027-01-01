//! Every `pivot-schema` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=pivot-schema) & binary(it)' <module>::`.

mod bundle;
mod conformance;
mod lint;
mod lint_as_sent;
mod lint_claims;
mod lint_events;
mod lint_media;
mod lint_owed_ack;
mod lint_paths;
mod lint_prack;
mod lint_send;
mod lint_source;
mod part_compare;
mod recording_arms;
mod recording_fixture;
mod recording_wire;
mod schema_command;
