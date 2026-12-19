//! The media of one call of a capture: the records attached to its legs,
//! and the stream view of each of its RTP flows.

use std::collections::BTreeMap;

use rtp_trace::{MediaRecord, MediaTrace, StreamOptions, StreamView};
use rtp_wire::PayloadType;

use super::attach::Attachment;
use super::statement::Statement;
use super::CaptureMedia;
use crate::flow::CallGroup;

/// The encoding name of RFC 4733 telephone events in an `a=rtpmap`.
const TELEPHONE_EVENT: &str = "telephone-event";

/// The media of one call.
#[derive(Debug, Clone, Default)]
pub struct CallMedia {
    /// The records attached to the call's legs, in stamp order: those of
    /// its flows, and those of no flow (unreadable, or RTCP naming no
    /// sender) at an address a description of its legs states in force at
    /// the record's instant.
    pub trace: MediaTrace,
    /// The stream of each RTP flow, ordered by its first packet.
    pub streams: Vec<AttachedStream>,
}

/// One RTP flow of a call as one stream, with what it is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedStream {
    pub view: StreamView,
    pub attachment: Attachment,
    /// The telephone-event payload type the attached description binds
    /// (RFC 4733 §7.1), by which the view reads its events.
    pub telephone_event: Option<PayloadType>,
}

impl CaptureMedia {
    /// The media of `group`, its streams read with a gap past `gap_ms` of
    /// the sender's silence.
    pub fn call(&self, group: &CallGroup, gap_ms: u64) -> CallMedia {
        let mut by_event: BTreeMap<Option<PayloadType>, Vec<MediaRecord>> = BTreeMap::new();
        let mut records = Vec::new();
        for record in self.trace().records() {
            let Some(statement) = self.statement_of(record) else { continue };
            if !group.legs.contains(&statement.leg) {
                continue;
            }
            if record.flow().is_some() {
                by_event.entry(telephone_event(statement)).or_default().push(*record);
            }
            records.push(*record);
        }
        let mut streams: Vec<AttachedStream> = by_event
            .into_iter()
            .flat_map(|(telephone_event, records)| {
                let options = StreamOptions { gap_ms, telephone_event };
                MediaTrace::new(records).streams(&options).into_iter().filter_map(move |view| {
                    let attachment = self.attachment(&view.flow)?;
                    Some(AttachedStream { view, attachment, telephone_event })
                })
            })
            .collect();
        streams.sort_by_key(|s| s.view.first_stamp);
        CallMedia { trace: MediaTrace::new(records), streams }
    }

    /// The statement `record` belongs to: its flow's attachment's, else
    /// the one in force at its instant that states its destination, else
    /// its source.
    fn statement_of(&self, record: &MediaRecord) -> Option<&Statement> {
        let id = match record.flow().and_then(|flow| self.attachment(&flow)) {
            Some(attachment) => attachment.statement,
            None => {
                let at_us = self.at_us(record.stamp)?;
                self.stated
                    .in_force(record.to, at_us)
                    .or_else(|| self.stated.in_force(record.from, at_us))?
            }
        };
        self.stated.get(id)
    }
}

/// The payload type `statement` binds to telephone events.
fn telephone_event(statement: &Statement) -> Option<PayloadType> {
    statement
        .stream
        .rtpmaps
        .iter()
        .find(|(_, name, _)| name.eq_ignore_ascii_case(TELEPHONE_EVENT))
        .and_then(|(pt, _, _)| PayloadType::new(*pt))
}
