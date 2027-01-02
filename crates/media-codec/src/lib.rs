//! media-codec: audio codecs as a transcoder drives them, pure.
//!
//! - A [`Codec`] is a value the host puts in its table: what names it in a
//!   description, and the maker of its [`Decoder`] and [`Encoder`].
//! - Samples are 16-bit linear PCM of one channel at a [`Rate`], 8 or 16 kHz.
//! - [`PCMA`] and [`PCMU`] are G.711's two laws; between the two alone a call
//!   needs no decoding, [`LawMap`] turns one octet into the other.
//! - [`G722`] is G.722 at 64 kbit/s, at 16 kHz.
//! - [`Halver`] and [`Doubler`] take the sound from 16 to 8 kHz and back,
//!   where one codec is narrow and the other wide.
//!
//! A coder holds all its memory from the start: no call after that allocates.
//! No input panics: the crate indexes nothing, and clippy's
//! `arithmetic_side_effects` is denied, so every addition, subtraction and
//! multiplication is checked, wrapping or saturating by name.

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

mod codec;
mod concealment;
mod g711;
mod g722;
mod half_band;
mod line;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use codec::{
    Codec, DecodeError, Decoder, EncodeError, Encoder, Kind, Malformed, Params, Rate, RateRequest,
    Rates, Stated, Unsupported,
};
pub use g711::{
    alaw_decode, alaw_encode, mulaw_decode, mulaw_encode, Law, LawMap, G711, PCMA, PCMU,
};
pub use g722::G722;
pub use half_band::{Doubler, Halver};
