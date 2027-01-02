//! The media plane of a capture: the RTP and RTCP its signalling stated,
//! kept as the records a recorded run keeps (`rtp-trace`), each flow
//! attached to the description that stated its addresses.
//!
//! - **What is media.** A datagram the SIP filter passes over is media when
//!   its source or its destination is an address a description of the
//!   capture states: its first audio stream's RTP address or its RTCP
//!   address, the stated `a=rtcp` or the port above
//!   (`sip_message::sdp_stream`). A capture has no bind to say which plane a
//!   datagram is on; its own signalling says it. [`rtp_trace::Seen::of`]
//!   keeps of a media datagram what `rtp-wire` reads, else its length and
//!   hash as an unreadable record. Any other datagram stays `non_sip`.
//! - **The record.** In flight (a capture sees one point), stamped by its
//!   position in the capture-time order of every datagram of the capture, at
//!   the aligned instant of [`crate::align`]; its microseconds are kept
//!   beside it ([`CaptureMedia::at_us`]). Never the payload: its length and
//!   hash only.
//! - **Capture copies.** Identical datagrams (source, destination, bytes)
//!   closer than the flow model's dedup window, by any probe once aligned,
//!   are one packet the capture saw twice, as SIP's are: kept once, counted
//!   per flow ([`CaptureMedia::capture_dups`]). A sender's own repeat of a
//!   packet within the window reads the same: the count is what is left of
//!   it.
//! - **Attachment.** A flow is attached to the descriptions in force at its
//!   first packet that state its destination and its source
//!   ([`Attachment`]); a call's media is the records attached to its legs
//!   ([`CaptureMedia::call`]).
//! - **Screening.** The media rules in their screening use over a call's
//!   media ([`CaptureMedia::screen`]): against the sessions its hops state,
//!   one offer/answer exchange at a time, through the elements its answered
//!   exchanges show relaying the media, a verdict per stream; what the
//!   capture does not show of a call's start is not judged.
//! - **Limits.** A video stream and a second audio stream are not read:
//!   their datagrams stay `non_sip`. STUN or DTLS on a stated port is an
//!   unreadable record. A capture sees no delivery, so an answer holds for
//!   both ends from its capture instant and a packet an element kept is a
//!   note.
//!
//! ADR-0077 holds the decisions.

mod attach;
mod call;
mod chain;
mod document;
mod figures;
mod keep;
mod pairs;
mod screen;
mod sessions;
mod statement;

use std::collections::BTreeMap;

use rtp_trace::{Flow, MediaTrace};

pub use attach::{AnnouncedBy, Attachment};
pub use call::{AttachedStream, CallMedia};
pub use document::DOCUMENT_GAP_MS;
pub use screen::{CallScreening, Signalled, StreamScreening};
pub use statement::{Author, Statement};

use crate::flow::FlowLeg;
use crate::Datagram;
use statement::Stated;

/// The media of a whole capture: its records, the descriptions that made
/// them media, and the attachment of each flow.
#[derive(Debug, Clone, Default)]
pub struct CaptureMedia {
    trace: MediaTrace,
    at_us: Vec<u64>,
    stated: Stated,
    attachments: BTreeMap<Flow, Attachment>,
    capture_dups: BTreeMap<Flow, u64>,
    unreadable_dups: u64,
}

/// What the flow model hands the media reader: every datagram of the
/// capture, their capture-time order, their aligned instants and which of
/// them the SIP filter took, by input index.
pub(crate) struct Capture<'a> {
    pub datagrams: &'a [Datagram],
    pub order: &'a [usize],
    pub ts: &'a [u64],
    pub sip: &'a [Option<u64>],
    pub dedup_window_us: u64,
}

impl CaptureMedia {
    /// The media of `capture`, whose SIP built `legs`.
    pub(crate) fn read(capture: &Capture<'_>, legs: &[FlowLeg]) -> Self {
        let stated = Stated::of(legs);
        let kept = keep::keep(capture, &stated);
        let trace = MediaTrace::new(kept.records);
        let mut media = Self {
            trace,
            at_us: kept.at_us,
            stated,
            attachments: BTreeMap::new(),
            capture_dups: kept.capture_dups,
            unreadable_dups: kept.unreadable_dups,
        };
        media.attachments = attach::attach(&media);
        media
    }

    /// Every media record, in stamp order, and the flows they make.
    pub fn trace(&self) -> &MediaTrace {
        &self.trace
    }

    /// The aligned capture instant of the record stamped `stamp`, in
    /// microseconds since the Unix epoch.
    pub fn at_us(&self, stamp: u64) -> Option<u64> {
        let records = self.trace.records();
        let at = records.binary_search_by_key(&stamp, |r| r.stamp).ok()?;
        self.at_us.get(at).copied()
    }

    /// Every description of the capture that states a first audio stream,
    /// leg by leg, each leg's in capture order; an [`Attachment`] names
    /// one by its index here.
    pub fn statements(&self) -> &[Statement] {
        self.stated.statements()
    }

    /// The attachment of `flow`, a flow of [`trace`](Self::trace).
    pub fn attachment(&self, flow: &Flow) -> Option<Attachment> {
        self.attachments.get(flow).copied()
    }

    /// The copies of `flow`'s packets the capture saw twice and the reader
    /// kept once.
    pub fn capture_dups(&self, flow: &Flow) -> u64 {
        self.capture_dups.get(flow).copied().unwrap_or(0)
    }

    /// The copies of datagrams of no flow (unreadable, or RTCP naming no
    /// sender) the capture saw twice and the reader kept once.
    pub fn unreadable_dups(&self) -> u64 {
        self.unreadable_dups
    }
}

#[cfg(test)]
mod tests;
