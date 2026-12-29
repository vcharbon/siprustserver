//! Every `sip-net-testkit` integration test, in one binary (ADR-0030): a test
//! file is a module here, and a file left directly in `tests/` is a second copy
//! of the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=sip-net-testkit) & binary(it)' <module>::`.

mod contracts;
mod cross_rules;
mod link;
mod link_held;
mod link_left;
mod link_lost;
mod media_binds;
mod media_outside;
mod media_plane;
mod projection_scaling;
mod released_binds;
mod shared_address;
mod simulated;
mod stream_closed;
mod stream_dials;
mod stream_led;
mod stream_loss;
mod stream_places;
mod stream_pull;
mod stream_refused;
mod stream_secured;
mod streams;
