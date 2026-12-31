//! Every `http-net` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=http-net) & binary(it)' <module>::`.

mod backend;
mod backend_breaker;
mod breaker_growth;
mod classify;
mod real;
mod real_backend;
mod real_closes;
mod real_limits;
mod real_peer_ends;
mod real_timeout;
mod receipt;
