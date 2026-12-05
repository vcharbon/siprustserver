//! Test-only media harness: deterministic reference clips, the spectral audio
//! classifier that proves media reached the right peer, the comparison of the
//! audio a listener heard with the audio a stream sent
//! ([`audio::compare`]), a stand-in for a system that re-originates RTP
//! ([`reoriginate`]), and the RTP player a
//! media test plays and hears through ([`player`], `rtp-player`
//! re-exported). A media test moves the paused clock with
//! `sip_clock::testkit::advance_settled`, which runs a player's play at each
//! of its packet deadlines, and its scene's [`SendLedger`] fails it on a send
//! a player could not make.
//!
//! Carries no production code (ADR-0004).

pub mod audio;
pub mod reoriginate;
mod sends;

pub use rtp_player as player;
pub use sends::{Refused, SendLedger};

pub use audio::{
    classify, classify_sequence, matches_sequence, reference_clip, reference_clips, Classification,
    ClassifyOptions, ClipName, MediaVerdict, Segment, SequenceOptions, CLIP_NAMES,
    CLIP_SAMPLE_RATE,
};
