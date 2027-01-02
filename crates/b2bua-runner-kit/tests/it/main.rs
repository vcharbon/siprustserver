//! Every `b2bua-runner-kit` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=b2bua-runner-kit) & binary(it)' <module>::`.

// Shared fixtures, reached from a test module as `crate::support::…`.
mod support;

mod cdr_rabbitmq_brokers;
mod cdr_rabbitmq_delivery;
mod cdr_rabbitmq_link;
mod cdr_rabbitmq_panics;
mod cdr_rabbitmq_real_broker;
mod cdr_rabbitmq_runtime_drop;
mod home_over_tls;
mod outside_homes;
mod replication_ahead_of_sip;
mod worker_config;
