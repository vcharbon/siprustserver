//! Every `call` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=call) & binary(it)' <module>::`.

// Shared fixtures, reached from a test module as `crate::common::…`.
mod common;

mod attempts;
mod call_records;
mod callref;
mod carrying_legs;
mod codec_roundtrip;
mod compared;
mod counted_body;
mod counter_tops;
mod decode_bounds;
mod dialled_provisional;
mod dialog_pairs;
mod earlier_acks;
mod ending_keeps;
mod fronted_legs;
mod index_key;
mod instants;
mod invite_glare;
mod leg_home;
mod leg_ids;
mod leg_pairs;
mod lifecycle;
mod media_features;
mod model_helpers;
mod pending_targets;
mod reliable_answer;
mod request_records;
mod sent_request_pending;
mod sequence;
mod session_timers;
mod shown_provisionals;
mod stored_images;
mod timer_scope;
mod unstated_session_timers;
