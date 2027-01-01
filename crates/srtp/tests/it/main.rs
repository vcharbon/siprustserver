//! The integration tests of `srtp`: whole packets of independent
//! implementations and past a rollover, what one end protects the other takes
//! over loss, reordering and wraps, every refusal by its name with the state
//! and the buffer as they were, a new key in a session, over the keys and
//! the sources before it, the key stated again, the MKI, the SDES key
//! parameters, what a `Debug` prints, and the no-panic property lane
//! (ADR-0051 §8).

mod common;
mod independent;
mod mki;
mod newest;
mod no_panic_lane;
mod refusals;
mod rekey;
mod restate;
mod retired_keys;
mod rollover;
mod roundtrip;
mod sdes;
mod sdes_leniency;
mod secrecy;
