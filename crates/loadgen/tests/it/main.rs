//! Every `loadgen` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Every `loadgen` test, here and in the lib, is `#[ignore = "slow lane: loadgen"]`
//! (CLAUDE.md test-runtime policy), `pending_request` aside: one paused-clock
//! call in the default lane.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=loadgen) & binary(it)' --run-ignored only <module>::`.

mod callee_reinvite_net;
mod drain;
mod echo_peers;
mod failed_call_audit;
mod fake_net;
mod fake_rig;
mod from_user_net;
mod governor;
mod held_early_media_net;
mod judge_bytes;
mod ladder_net;
mod late_answer_net;
mod late_final;
mod live_report;
mod loss_views;
mod lost_ring_net;
mod mux_claims;
mod mux_from_user;
mod mux_picker;
mod open_files;
mod options_after_release_net;
mod outcome_records;
mod pending_request;
mod samples;
mod smoke;
mod stop;
mod stop_ends_calls;
mod stray_cancel_net;
mod teardown_release;
mod waiver_lane;
