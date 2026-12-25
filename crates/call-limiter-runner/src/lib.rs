//! `call-limiter-runner` — what the deployed limiter process adds to
//! `call-limiter`: the periodic janitor of its store, and the `/metrics`
//! body's catalogue.

// ADR-0051 §3
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod janitor;
pub mod metrics_body;
