//! Every `repl-net` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=repl-net) & binary(it)' <module>::`.

mod no_panic_lane;
mod property;
mod roundtrip;
mod wire_batch;
mod writer_reader_bounds;
