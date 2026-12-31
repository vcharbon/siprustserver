//! rtp-player: the RTP player on a [`sip_net::UdpEndpoint`].
//!
//! A [`Player`] owns an `rtp-player-core` stream and listener. Each play is
//! a task that asks the stream what is due, sends it to the far address and
//! sleeps on `tokio::time` until the next deadline; it ends with what it
//! [`Sent`]. The far address can change while a play runs. A reader task per
//! endpoint feeds the listener every datagram at the instant it is read,
//! and [`Player::heard`] reads what arrived at any time. A player bound as a
//! pair sends its RTCP reports, when configured, from the port above its
//! RTP port, at their deadlines, and a BYE when it stops.
//!
//! A party that secures its media plays over a [`SecuredEndpoint`], which
//! protects and unprotects its packets by the keys of its [`SecuredMedia`].
//!
//! The endpoint and the clock are the caller's: over the simulated fabric
//! under a paused clock a play sends each packet at its own instant as the
//! test advances time, and over real UDP it is the same code.
//!
//! [`PTIME`] and [`FRAME_SAMPLES`] are the default packet time and the
//! samples of one frame of it; the core's types a script and a report are
//! made of are re-exported.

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

mod config;
mod pace;
mod player;
mod secured;
mod send_errors;
mod shared;

pub use config::{Far, PlayerConfig, PlayerError};
pub use pace::Sent;
pub use player::Player;
pub use rtp_player_core::{
    Began, Codec, Heard, HeardEvent, HeardRtcp, HeardStream, Limits, ListenConfig, Numbering,
    ReportConfig, Script, ScriptError, StreamConfig, Tape, TapedPacket, ToneEvent, Verb,
    EVENT_PAYLOAD_NUMBER, FRAME_SAMPLES, MAX_PTIME_MS, PTIME,
};
pub use secured::{SecuredCounts, SecuredEndpoint, SecuredMedia};
pub use send_errors::SendErrors;
