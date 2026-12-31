//! srtp: RTP and RTCP protected and unprotected, pure (RFC 3711, RFC 7714),
//! and the SDES key parameters that carry a key (RFC 4568).
//!
//! - A [`Protector`] sends under one [`MasterKey`], an [`Unprotector`]
//!   receives under one. Each takes its key by value: a key of this crate
//!   opens one context, since two senders under one key spend each index
//!   twice (RFC 3711 §9.1).
//! - Both work in the caller's buffer. A packet of a source already known
//!   allocates nothing.
//! - A [`Refusal`] changes no state and leaves no plaintext: the caller's
//!   buffer is as it was given.
//! - A sender starts each source at rollover counter 0, and so does a
//!   receiver. A receiver that hears a source for the first time after that
//!   source's sequence number has wrapped refuses it for good as
//!   [`Refusal::AuthenticationFailed`]: SDES signals no rollover counter
//!   (RFC 4568 §6.4), and neither side is told another.
//! - What the caller owes: a master key of its own per direction and per
//!   session, and random (RFC 3711 §9.1); this crate cannot see that two
//!   contexts were given the same bytes.
//!
//! No input panics: the crate indexes nothing, and every addition,
//! subtraction and multiplication is checked, wrapping or saturating by name.
//!
//! Key material lives on the heap and is wiped on drop: the master key, the
//! session salts, the AES round keys, the GHASH key and the HMAC states. Out
//! of reach, on the stack: what the set-up of a context moves to the heap,
//! the libraries' own copy of an HMAC key, and the keystream of the last
//! packet.

#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::iter_over_hash_type,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
#![forbid(unsafe_code)]

mod budget;
mod cm;
mod gcm;
mod index;
mod kdf;
mod key;
mod located;
mod protect;
mod refusal;
pub mod sdes;
mod sources;
mod suite;
mod transform;
mod unprotect;

pub use index::REPLAY_WINDOW;
pub use key::{KeyLengthError, Lifetime, MasterKey};
pub use protect::Protector;
pub use refusal::Refusal;
pub use suite::Suite;
pub use unprotect::Unprotector;

/// The longest packet either context takes, protected: what a UDP datagram's
/// length field holds, within the 2^16 AES blocks one packet index may key
/// (RFC 3711 §4.1.1).
pub const MAX_PACKET_LEN: usize = 65_535;

#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod vectors_tests;
