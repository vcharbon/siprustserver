//! Every `media-harness` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=media-harness) & binary(it)' <module>::`.

mod audio_comparator;
mod compare;
mod frame_location;
mod media_e2e;
mod negotiate;
mod reoriginated;
mod send_ledger;
