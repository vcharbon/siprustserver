//! rtp-player-core: the arithmetic of an RTP endpoint that plays scripts
//! and reads what it hears, pure.
//!
//! - A [`Stream`] plays a [`Script`] of [`Verb`]s (say PCM, stay silent,
//!   send an RFC 4733 event, hold, restart, leap, take up a [`Numbering`]) as RTP packets of its
//!   [`Codec`]: G.711, or G.729's frame shape with opaque frames. Its owner
//!   asks [`Stream::next_rtp`] what is due at an instant, and gets a packet
//!   with its deadline or the instant to ask again; the stream never sleeps.
//!   [`Stream::next_rtcp`] does the same for its RTCP reports, a compound SR
//!   or RR and SDES CNAME at a stated interval, sent on the port above the
//!   RTP one.
//! - A [`Listener`] reads every datagram of an endpoint's two flows into
//!   what it [`Heard`]: decoded PCM in arrival order, the events, each
//!   source's reception and RTCP, and, where asked, a [`Tape`] of each
//!   G.711 packet with the instant it was read and its header. Its state
//!   per SSRC is bounded.
//! - [`play_out`] turns a tape into the audio an endpoint plays of it,
//!   [`Played`]: placed by timestamp through a playout buffer of a stated
//!   depth, a late packet not played, a copy played once.
//! - Time is a [`std::time::Duration`] since an origin the owner keeps, and
//!   every random value (SSRC, first sequence number, first timestamp) is
//!   drawn from the stream's seed by a generator of the crate's own, so a
//!   script run twice from one seed gives the same bytes.
//!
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

mod bits;
mod clock;
mod codec;
mod config;
mod draws;
mod event_out;
mod g711;
mod heard;
mod listen;
mod numbering;
mod playout;
mod reports;
mod script;
mod source;
mod stream;
mod tape;

pub use clock::CLOCK_RATE;
pub use codec::{Codec, G729_FRAME_OCTETS, G729_FRAME_SAMPLES};
pub use config::{
    ConfigError, Opening, ReportConfig, StreamConfig, EVENT_PAYLOAD_NUMBER, FRAME_SAMPLES,
    MAX_PTIME_MS, PTIME, REPORT_INTERVAL,
};
pub use g711::{alaw_decode, alaw_encode, mulaw_decode, mulaw_encode};
pub use heard::{Flow, Heard, HeardEvent, HeardRtcp, HeardStream, Limits, ListenConfig};
pub use listen::Listener;
pub use numbering::Numbering;
pub use playout::{
    play_out, Played, PlayoutConfig, PlayoutCounts, LATE_IN_A_ROW_RESYNC, PLAYOUT_DEPTH,
};
pub use reports::ntp_at;
pub use script::{Script, ScriptError, ToneEvent, Verb};
pub use stream::{Began, Packet, PlayId, RtcpStep, RtpStep, Stream};
pub use tape::{Tape, TapedPacket};
