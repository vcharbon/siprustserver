//! srtp: RTP and RTCP protected and unprotected, pure (RFC 3711, RFC 7714),
//! and the SDES key parameters that carry a key (RFC 4568).
//!
//! - A [`Protector`] sends under one [`MasterKey`], an [`Unprotector`]
//!   receives under one. The sender takes its key by value, so a key of this
//!   crate opens one: two senders under one key spend each index twice
//!   (RFC 3711 §9.1). A receiver may borrow it.
//! - Both work in the caller's buffer. A packet of a source already known
//!   allocates nothing, but for the first it is heard by under a new key.
//! - A [`Refusal`] changes no state and leaves no plaintext: the caller's
//!   buffer is as it was given.
//! - A sender starts each source at rollover counter 0: SDES signals none
//!   (RFC 4568 §6.4). A receiver takes a source it first hears at counter 0,
//!   or at 1 with a number under 2^15. One first heard later it refuses for
//!   good, as [`Refusal::AuthenticationFailed`].
//! - A receiver tells the counter from the packet's number alone: a loss of
//!   2^15 packets of a source or more, 11 minutes at 50 a second, leaves it
//!   guessed wrong, and the source refused until its counters start again under
//!   a new key.
//! - A new description of the session: under the same key, which
//!   [`Protector::holds`] and [`Unprotector::holds`] tell, the context is kept,
//!   and `restated` takes another MKI or lifetime; under another key, `rekeyed`
//!   carries the rollover counters on.
//! - `new` starts the counters again, under a key never used, for the end that
//!   sends from another address or port (RFC 4568 §7.1.4). Its own key is the
//!   one that MUST change. A peer that moved is given a new key of ours too: its
//!   new endpoint may not hold our counters.
//! - A peer that moved and repeats its key: a receiver may keep its context,
//!   which refuses all it took before and, for good, a peer that started its
//!   counters again; or open another with `new`, which hears that peer and takes
//!   a recording of it once more.
//! - What the caller owes: a master key of its own per direction and per
//!   session, and random (RFC 3711 §9.1), given to one context. This crate sees
//!   a key given twice only through `holds` and along one line of `rekeyed`.
//!
//! No input panics: the crate indexes nothing, and every addition,
//! subtraction and multiplication is checked, wrapping or saturating by name.
//!
//! Key material lives on the heap and is wiped on drop: the master key, the
//! session salts, the AES round keys, the GHASH key and the HMAC states. A
//! context keeps no master key, only a MAC that tells it from another. Out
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
mod identity;
mod index;
mod kdf;
mod key;
mod located;
mod mki;
mod protect;
mod refusal;
pub mod sdes;
mod session;
mod sources;
mod suite;
mod transform;
mod unprotect;

pub use budget::PacketsLeft;
pub use identity::KeyIdentity;
pub use index::{REPLAY_WINDOW, SHORT_WINDOW};
pub use key::{KeyLengthError, Lifetime, MasterKey, OtherKey, RekeyError, MAX_KEYS};
pub use mki::Mki;
pub use protect::{Protector, ProtectorOf, ShortProtector};
pub use refusal::Refusal;
pub use suite::Suite;
pub use unprotect::{Taken, Unprotector};

/// The longest packet either context takes, protected: what a UDP datagram's
/// length field holds, within the 2^16 AES blocks one packet index may key
/// (RFC 3711 §4.1.1).
pub const MAX_PACKET_LEN: usize = 65_535;

#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod vectors_tests;
