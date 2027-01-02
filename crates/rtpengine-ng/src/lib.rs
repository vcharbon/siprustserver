//! rtpengine-ng — the NG control protocol of the rtpengine media relay, as a
//! media port speaks it, pure.
//!
//! - [`bencode`]: the reader, borrowing and bounded (input, depth, values);
//! - [`frame`]: a cookie, a space, one dictionary;
//! - [`request`]: the requests (`offer`, `answer`, `delete`, `list`,
//!   `query`), written as bencode;
//! - [`reply`]: the outcome of a reply, the relay port it describes, the
//!   names a `list` gives, a session's statistics;
//! - [`heard`]: what of a session's statistics is a party's RTP;
//! - [`description`]: the session description the port writes;
//! - [`secured`]: what a side secured by SDES adds to both;
//! - [`webrtc`]: what a session with a WebRTC side adds to both;
//! - [`cookie`]: the cookie mint and the retry table;
//! - [`callback`]: the session the relay's callback names when it lets a
//!   session go on its own timer, read by the body's fixed frame.
//!
//! A session is one relay call: its `call-id` is the session's name, its
//! two sides two fixed tags. An opening is an `offer` then an `answer`, both
//! of a placeholder, the offer's listing every dynamic payload number too;
//! each side's party is stated by an `answer`, the caller
//! side's with the tags swapped, which the relay refuses for a call it does
//! not hold and so never creates a session; a release is a `delete`
//! that names no tag, at once.
//!
//! A key (RFC 4568) shows in no `Debug` and no error of this crate, and what
//! it holds of one is wiped on drop; an ICE password shows in none either. The
//! datagram a caller hands in or is handed is the caller's to wipe.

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

pub mod bencode;
pub mod callback;
pub mod cookie;
pub mod description;
pub mod frame;
pub mod heard;
pub mod reply;
pub mod request;
pub mod secured;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod webrtc;

pub use cookie::{Cookie, CookieMint, RetryTable, Slot};
pub use description::{Direction, Stream};
pub use request::{Learning, Request, Side};
pub use secured::{CryptoLine, Described, Profile};
