//! Shape mode on a hosted lane: each endpoint plays the streams the
//! document's `media` gives its leg's actor (`PCAP2TEST_PIVOT_V3.md` §12),
//! in their shape and timing, with synthetic audio, toward the address the
//! system under test states on that leg, and the run's media trace is
//! judged at the cell's end.
//!
//! - `plan`: which legs carry media and which streams each endpoint plays,
//!   or why one is not played; pure over the document.
//! - `script`: a stream's shape as the player's script; pure.
//! - `fold`: what a leg's endpoint does, folded over what its recording
//!   tells: what to play, where to, and when it ends; pure.
//! - `director`: the endpoints bound before the run, and the tap that feeds
//!   each leg's fold and does what it answers. `voice`: what each endpoint
//!   says and where that audio comes from.
//! - `figures`: what came out, per leg and direction, off the trace: sent,
//!   heard, the cut at the start and the loss after it, banded, the
//!   longest run lost and the payload types sent; `events`: the telephone
//!   events each stream sent and each leg heard; pure.
//! - `report`: the media rules over the trace, `media.json` in the bundle,
//!   and the cell's media lines; `said` puts its figures in words, and
//!   `summary` sums them up on the deciding line.
//! - `audio`: the audio model, where the lane asks for it: each stream
//!   judged by the audio its listener played out (`listening`) against the
//!   audio it sent, rebuilt from its script (`sent_audio`), into the packet
//!   model's figures; pure.
//! - `tape`: what a stream's listener heard, placed on the stream's media
//!   clock, only what its own player sent; pure. `wave`: the WAV file of
//!   such samples; pure. `keep`: those files written into the bundle, where
//!   the lane asks for them, under its bound; under the audio model, what
//!   the listener played out.
//!
//! The audio is synthetic (a reference voice of `media-harness`); no
//! payload of a capture is read.

mod audio;
pub mod dialog;
pub mod director;
pub mod events;
pub mod figures;
pub mod fold;
pub mod keep;
mod listening;
pub mod plan;
pub mod plane;
pub mod report;
mod said;
pub mod script;
mod sent_audio;
pub mod summary;
pub mod tape;
pub mod voice;
pub mod wave;
