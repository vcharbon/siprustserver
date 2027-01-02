//! rtpengine-control — a process's side of an rtpengine relay's NG control
//! protocol ([`rtpengine_ng`]), over UDP through `sip-net`'s network seam. It
//! knows no call engine.
//!
//! [`Control`] carries a request to the relay and its reply back. Each is sent
//! under one cookie, again after each wait of the settings' schedule while no
//! reply came. A command equal to one not yet settled is sent under its cookie
//! again, so the relay answers it from its cache; any other gets a new one. A
//! reply is read only from the control address and under the cookie of a
//! request awaiting one; every other datagram is dropped and counted
//! ([`ControlCounters`]). The task reading the replies is supervised (ADR-0051
//! §5) in the restart table its host gives it. When the endpoint closes, every
//! request fails at once ([`NoReply::Closed`]).
//!
//! [`WebrtcSession`] is a session of one WebRTC side and one plain RTP side.
//!
//! No key and no ICE password shows in a log, an error or a `Debug`. The
//! network seam's buffers are not wiped, and the control network carries each
//! in the clear.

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

mod channel;
mod control;
mod counters;
mod settings;
mod webrtc;

pub use channel::{NoReply, Patience, Reply};
pub use control::{released_frame, Control};
pub use counters::ControlCounters;
pub use settings::ControlSettings;
pub use webrtc::{Answering, Ended, Offering, Opening, SessionError, Unserved, WebrtcSession};
