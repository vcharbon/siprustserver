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
//! - `negotiated`: the descriptions in force on a leg; pure.
//! - `declined`: what the party refuses against its case; pure.
//! - `director`: the endpoints bound before the run (`bind`), one per socket
//!   of a leg (`sockets`), and the tap that feeds
//!   each leg's fold and does what it answers (`outcome`); `book`: the
//!   numberings a leg's streams leave and take up. `voice`: what each endpoint
//!   says and where that audio comes from.
//! - `figures`: what came out, per leg and direction, off the trace: sent,
//!   heard, the cut at the start and the loss after it, banded, the
//!   longest run lost and the payload types sent; `events`: the telephone
//!   events each stream sent and each leg heard; pure.
//! - `expected`: what an authored case expects of them; `digits` the digits
//!   it states, `leaps` the numbering a leg hears; pure.
//! - `path`: the network between a party and the system, around its sockets.
//! - `secure`: SRTP on a party's sockets, beneath the record of what they
//!   sent and took, its keys in the descriptions of its leg.
//! - `report`: the media rules over the trace, `media.json` in the bundle,
//!   and the cell's media lines; `said` puts its figures in words, and
//!   `summary` sums them up on the deciding line.
//! - `system`: what the rules charge to the system of what it sent each party,
//!   by how much audio it is; a lane of its own decides by it; pure.
//! - `audio`: the audio model, where the lane asks for it: each stream
//!   judged by the audio its listener played out (`listening`) against the
//!   audio it sent, rebuilt from its script (`sent_audio`), into the packet
//!   model's figures; pure.
//! - `tape`: what a stream's listener heard, placed on the stream's media
//!   clock, only what its own player sent; pure. `wave`: the WAV file of
//!   such samples; pure. `keep`: those files written into the bundle, where
//!   the lane asks for them, under its bound; under the audio model, what
//!   the listener played out. `listeners`: one more file per leg, all
//!   that its endpoint took over the whole call (`received`).
//!
//! The audio is synthetic (a reference voice of `media-harness`); no
//! payload of a capture is read.

mod audio;
mod bind;
mod book;
mod declined;
pub mod dialog;
mod digits;
pub mod director;
pub mod events;
mod expected;
pub mod figures;
pub mod fold;
pub mod keep;
mod leaps;
pub mod listeners;
mod listening;
mod negotiated;
mod outcome;
pub mod path;
pub mod plan;
pub mod plane;
pub mod received;
pub mod report;
mod said;
pub mod script;
pub mod secure;
mod sent_audio;
mod sent_records;
pub mod sockets;
pub mod summary;
pub mod system;
pub mod tape;
pub mod unplayed;
pub mod voice;
pub mod wave;
