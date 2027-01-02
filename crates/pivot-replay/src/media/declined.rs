//! The streams a party refuses (RFC 3264 §6): as the case's own description
//! does, or against it, because the offer that reached the party is not one
//! its lane takes. The second fails the cell, and this says why. Pure.

use std::collections::BTreeSet;

use sip_message::sdp_doc::parse_sdp_body;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::sniff;

use super::secure::exchange::negotiates;
use super::secure::{is_secured, KeyFault};

/// A description the party sent, as its leg's fold reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Own {
    pub(super) stream: StatedStream,
    /// Whether it refuses a stream its case does not.
    pub(super) declined: bool,
}

/// Whether `description` refuses its first audio stream.
pub(super) fn refuses(description: &[u8]) -> bool {
    first_audio_stream(description).is_some_and(|stream| stream.refused)
}

/// What a leg's party refused, and what the system last described there. Its
/// `Debug` leaves the descriptions out: they may hold keys.
#[derive(Clone, Default)]
pub(super) struct Declined {
    /// Whether the party's media is SRTP.
    secured: bool,
    /// The descriptions whose refusal is the case's own.
    of_case: BTreeSet<Vec<u8>>,
    /// The transport and the formats of the system's first audio stream;
    /// `None` where its latest description has none to take.
    offered: Option<(String, String)>,
    faults: Vec<KeyFault>,
}

impl std::fmt::Debug for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Declined").field("faults", &self.faults).finish_non_exhaustive()
    }
}

impl Declined {
    pub(super) fn new(secured: bool) -> Self {
        Self { secured, ..Self::default() }
    }

    /// The case itself refuses the stream in `description`, as it is sent.
    pub(super) fn is_of_case(&mut self, description: &[u8]) {
        self.of_case.insert(description.to_vec());
    }

    /// The system sent `wire` on the leg.
    pub(super) fn heard(&mut self, wire: &[u8]) {
        if !negotiates(wire) {
            return;
        }
        let Some(description) = sniff::session_description(wire) else { return };
        let Some(doc) = parse_sdp_body(description) else { return };
        let audio = doc.media.iter().find(|media| media.r#type.eq_ignore_ascii_case("audio"));
        let live = audio.filter(|media| media.port != Some(0));
        self.offered = live.map(|media| (media.transport.clone(), media.formats.join(" ")));
    }

    /// The party sent `wire`; why it refuses a stream in it that its case does
    /// not is said once.
    pub(super) fn said(&mut self, wire: &[u8]) {
        let own = sniff::session_description(wire).and_then(|own| self.own(own));
        if !own.is_some_and(|own| own.declined) || !negotiates(wire) {
            return;
        }
        let fault = self.reason();
        if !self.faults.contains(&fault) {
            self.faults.push(fault);
        }
    }

    /// The party's `description`; `None` where it has no audio stream.
    pub(super) fn own(&self, description: &[u8]) -> Option<Own> {
        let stream = first_audio_stream(description)?;
        let declined = stream.refused && !self.of_case.contains(description);
        Some(Own { stream, declined })
    }

    fn reason(&self) -> KeyFault {
        let media = if self.secured { "SRTP" } else { "RTP" };
        match &self.offered {
            None => KeyFault::of("no-stream", "no audio stream to take where the case has one"),
            Some((transport, _)) if is_secured(transport) != self.secured => {
                let kind = if self.secured { "plain-profile" } else { "secured-profile" };
                KeyFault::of(kind, format!("{transport} where the media is {media}"))
            }
            Some((transport, formats)) => {
                let detail = format!("{transport} {formats} refused by a party of {media}");
                KeyFault::of("refused-stream", detail)
            }
        }
    }

    /// Why the party refused what its case does not.
    pub(super) fn faults(&self) -> &[KeyFault] {
        &self.faults
    }
}
