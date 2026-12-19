//! rtp-rules: the media rules over a media trace, pure.
//!
//! - A [`Checker`] is fed a trace's [`MediaRecord`](rtp_trace::MediaRecord)s
//!   in stamp order and keeps per flow and per path what its rules need, so
//!   a long trace is read once; [`check`] runs it over a whole
//!   [`MediaTrace`](rtp_trace::MediaTrace).
//! - Each [`Rule`] cites its reference; a [`Finding`] names its [`Kind`],
//!   its [`Level`], its flow, the stamp and instant of the first packet it
//!   was seen at and a short fact, and counts the later ones of its kind on
//!   its flow.
//! - The same rules serve two [`Purpose`]s: screening a capture, whose
//!   [`Report::screen`] gives each stream a [`Fitness`], and asserting a
//!   test, which [`Report::failing`] fails.
//! - The rules against the signalling read a [`Signalling`] the caller
//!   fills: each [`Session`]'s [`Description`]s over time and its end. The
//!   crate reads no SIP and no SDP.
//! - Through an element that does not touch RTP (its addresses named in
//!   the [`Options`]), every packet out equals a packet in; what it did not
//!   forward is counted per hop in ([`Report::forwarding`]).
//! - The rules compare instants within a [`Tolerance`]: exact on the paused
//!   clock, a few milliseconds on a capture.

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

mod checker;
mod copy_key;
mod elements;
mod finding;
mod flow;
mod formats;
mod kept;
mod losses;
mod negotiated;
mod pass_through;
mod path;
mod report;
mod rtcp;
mod rule;
mod session_view;
mod signalling;
mod tolerance;

pub use checker::{check, Checker, Options};
pub use elements::Elements;
pub use finding::Finding;
pub use formats::{Carried, Format, Formats};
pub use kept::{FlowIn, Kept, KeptFlow};
pub use pass_through::{Forwarding, Hop};
pub use report::{Fitness, Report, Screened};
pub use rule::{Kind, Level, Purpose, Rule};
pub use signalling::{
    Description, Direction, Ending, Exchange, Instants, Opening, Outcome, Session, Signalling,
};
pub use tolerance::Tolerance;
