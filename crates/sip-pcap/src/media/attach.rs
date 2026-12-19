//! Each flow of a capture attached to the descriptions that stated its
//! addresses.

use std::collections::BTreeMap;

use rtp_trace::Flow;

use super::CaptureMedia;

/// Which addresses of a flow a description in force at its first packet
/// states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncedBy {
    /// Its source's only: a destination no description states.
    Source,
    /// Its destination's only.
    Destination,
    /// Both.
    Both,
}

/// Where a flow belongs: the statement of its destination in force at its
/// first packet, or, when no description states the destination, the
/// statement of its source; and which of its addresses were stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attachment {
    /// An index into [`CaptureMedia::statements`]: its leg, its hop and its
    /// author are the flow's.
    pub statement: usize,
    pub announced_by: AnnouncedBy,
}

/// The attachment of every flow of `media`'s trace. Every flow has one: a
/// datagram is media only when a statement names its source or its
/// destination.
pub(super) fn attach(media: &CaptureMedia) -> BTreeMap<Flow, Attachment> {
    let trace = media.trace();
    trace
        .flows()
        .filter_map(|flow| {
            let first = trace.flow(flow).next()?;
            let at_us = media.at_us(first.stamp)?;
            let destination = media.stated.in_force(flow.to, at_us);
            let source = media.stated.in_force(flow.from, at_us);
            let attachment = match (destination, source) {
                (Some(statement), Some(_)) => {
                    Attachment { statement, announced_by: AnnouncedBy::Both }
                }
                (Some(statement), None) => {
                    Attachment { statement, announced_by: AnnouncedBy::Destination }
                }
                (None, Some(statement)) => {
                    Attachment { statement, announced_by: AnnouncedBy::Source }
                }
                (None, None) => return None,
            };
            Some((*flow, attachment))
        })
        .collect()
}
