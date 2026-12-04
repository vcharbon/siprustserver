//! media-signalling: what SIP negotiated for its media, as the media rules
//! read it, pure.
//!
//! - A [`Reading`] is fed a trace's SIP [`Message`]s in the order their
//!   authors sent them, each into the session its caller names: a harness
//!   names one per Call-ID, a capture reader one per hop that states its own
//!   descriptions. It reads each session's offers and their outcomes, a
//!   [`Description`](rtp_rules::Description) per session description a
//!   message carries (the first audio stream of each,
//!   [`sip_message::sdp_stream`]), and how the session ended.
//! - [`Reading::finish`] gives the [`Signalling`] the rules against the
//!   signalling read, and the [`Formats`] the descriptions' `rtpmap`s bind; `None` when no message carried a
//!   session description, so a trace whose media no SIP negotiated runs no
//!   rule against it.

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

mod described;
mod early;
mod ending;
mod rounds;

use std::collections::BTreeMap;

use rtp_rules::{Formats, Instants, Session, Signalling};

pub use described::{bound, description, stated};

use described::Described;
use ending::Ending;
use rounds::Rounds;

/// One SIP message as its dialog's two ends saw it: its bytes, its
/// author's send and its delivery to the other end.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    pub raw: &'a [u8],
    pub at: Instants,
}

/// One session read so far: its offers and their outcomes, and how it
/// ended.
#[derive(Debug, Default)]
struct Read {
    rounds: Rounds,
    ending: Ending,
}

/// The signalling of a trace read one message at a time, each into the
/// session `K` names.
#[derive(Debug)]
pub struct Reading<K> {
    sessions: BTreeMap<K, Read>,
    formats: Formats,
    described: bool,
}

impl<K: Ord> Default for Reading<K> {
    fn default() -> Self {
        Self { sessions: BTreeMap::new(), formats: Formats::rfc3551(), described: false }
    }
}

impl<K: Ord> Reading<K> {
    /// No message read yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// `message`, the next one sent in the session `session` names.
    pub fn feed(&mut self, session: K, message: &Message<'_>) {
        let read = self.sessions.entry(session).or_default();
        let stream = stated(message.raw);
        if let Some(stream) = &stream {
            self.formats = bound(std::mem::take(&mut self.formats), stream);
            self.described = true;
        }
        let described = stream.map(|s| Described {
            media_line: s.media_line,
            refused: s.refused,
            description: description(message, s),
        });
        read.rounds.feed(message, described);
        read.ending.feed(message);
    }

    /// The sessions read, ordered by `K`, those with no exchange left out,
    /// and the formats their descriptions bind; `None` when no message
    /// carried a session description.
    pub fn finish(self) -> Option<(Signalling, Formats)> {
        let (sessions, formats) = self.finish_by_session()?;
        let sessions = sessions.into_values().filter(|s| !s.exchanges.is_empty()).collect();
        Some((Signalling { sessions }, formats))
    }

    /// Every session read, by the `K` that named it, and the formats their
    /// descriptions bind; `None` when no message carried a session
    /// description.
    pub fn finish_by_session(self) -> Option<(BTreeMap<K, Session>, Formats)> {
        let sessions = self
            .sessions
            .into_iter()
            .map(|(key, read)| {
                let mut session = read.rounds.session;
                session.ended = read.ending.ended();
                (key, session)
            })
            .collect();
        self.described.then_some((sessions, self.formats))
    }
}
