//! The stream view of an RTP flow: what a ladder draws as one bar, read
//! the same from a run's records and from a capture's.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_wire::{PayloadType, Ssrc, Timestamp};

use crate::record::{Fate, Flow, MediaRecord};
use crate::seen::RtpFields;
use crate::trace::MediaTrace;

/// The silence between two packets of a stream past which the view marks a
/// gap: five 20 ms packet times.
pub const DEFAULT_GAP_MS: u64 = 100;

/// What a stream view is read with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOptions {
    /// A silence of more than this many milliseconds between two packets of
    /// a stream is a [`StreamEventKind::Gap`].
    pub gap_ms: u64,
    /// The payload type the session negotiated for RFC 4733 telephone
    /// events; `None` reads no packet as an event.
    pub telephone_event: Option<PayloadType>,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self { gap_ms: DEFAULT_GAP_MS, telephone_event: None }
    }
}

/// What happened in a stream, at one of its packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEventKind {
    /// The stream's first packet.
    Start,
    /// The stream's SSRC is new on its source and destination, where
    /// `previous` was the SSRC of the stream that started there last.
    SsrcChange { previous: Ssrc },
    /// A packet after the first with the marker bit set, not a telephone
    /// event.
    Marker,
    /// The first packet of an RFC 4733 event (§2.5.1.2): a packet of the
    /// telephone-event payload type whose timestamp, the event's start,
    /// differs from that of the stream's previous telephone-event packet.
    /// The event's code is in the payload, which a record does not keep.
    TelephoneEvent { timestamp: Timestamp },
    /// The packet ends a silence of `silent_ms`, more than the options'
    /// gap.
    Gap { silent_ms: u64 },
    /// The stream's last packet.
    Stop,
}

/// One event of a stream, at the stamp and instant of its packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEvent {
    pub stamp: u64,
    pub at_ms: u64,
    pub kind: StreamEventKind,
    /// Whether the packet the event is at reached its taker.
    pub delivered: bool,
}

/// The RTP packets of one flow seen as one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamView {
    pub flow: Flow,
    pub first_stamp: u64,
    pub first_ms: u64,
    pub last_stamp: u64,
    pub last_ms: u64,
    /// The packets sent.
    pub packets: u64,
    /// The packets the network's loss model discarded.
    pub lost: u64,
    /// The payload types, in the order the stream first carried each.
    pub payload_types: Vec<PayloadType>,
    /// The events, in stamp order: `Start` first, `Stop` last.
    pub events: Vec<StreamEvent>,
}

/// The stream of each RTP flow of `trace`, ordered by first stamp.
pub(crate) fn streams(trace: &MediaTrace, options: &StreamOptions) -> Vec<StreamView> {
    let mut views: Vec<StreamView> =
        trace.flows().filter_map(|flow| stream(flow, trace.flow(flow), options)).collect();
    views.sort_by_key(|v| v.first_stamp);
    let mut last_on_path: BTreeMap<(SocketAddr, SocketAddr), Ssrc> = BTreeMap::new();
    for view in &mut views {
        let path = (view.flow.from, view.flow.to);
        let previous = last_on_path.insert(path, view.flow.ssrc);
        if let (Some(previous), Some(&start)) = (previous, view.events.first()) {
            let change = StreamEvent { kind: StreamEventKind::SsrcChange { previous }, ..start };
            let rest = std::mem::take(&mut view.events).into_iter().skip(1);
            view.events = [start, change].into_iter().chain(rest).collect();
        }
    }
    views
}

/// The view of the RTP packets among `records`, or `None` when there is
/// none.
fn stream<'a>(
    flow: &Flow,
    records: impl Iterator<Item = &'a MediaRecord>,
    options: &StreamOptions,
) -> Option<StreamView> {
    let mut view: Option<StreamView> = None;
    let mut last_delivered = false;
    let mut event_timestamp: Option<Timestamp> = None;
    for record in records {
        let Some(rtp) = record.seen.rtp() else { continue };
        let at = |kind| StreamEvent {
            stamp: record.stamp,
            at_ms: record.at_ms,
            kind,
            delivered: record.delivered(),
        };
        let first = view.is_none();
        let v = view.get_or_insert_with(|| empty(flow, record, at(StreamEventKind::Start)));
        v.packets = v.packets.saturating_add(1);
        v.lost = v.lost.saturating_add(u64::from(record.fate == Fate::Lost));
        if !v.payload_types.contains(&rtp.payload_type) {
            v.payload_types.push(rtp.payload_type);
        }
        let silent_ms = record.at_ms.saturating_sub(v.last_ms);
        if silent_ms > options.gap_ms {
            v.events.push(at(StreamEventKind::Gap { silent_ms }));
        }
        if let Some(kind) = packet_event(rtp, first, &mut event_timestamp, options) {
            v.events.push(at(kind));
        }
        v.last_stamp = record.stamp;
        v.last_ms = record.at_ms;
        last_delivered = record.delivered();
    }
    let mut view = view?;
    view.events.push(StreamEvent {
        stamp: view.last_stamp,
        at_ms: view.last_ms,
        kind: StreamEventKind::Stop,
        delivered: last_delivered,
    });
    Some(view)
}

/// The event a stream's packet `rtp` is, beside a start, a gap or a stop:
/// the first packet of a telephone event, whose timestamp differs from that
/// of the stream's previous telephone-event packet, `event_timestamp`; or a
/// marker on any other packet but the stream's `first`.
fn packet_event(
    rtp: &RtpFields,
    first: bool,
    event_timestamp: &mut Option<Timestamp>,
    options: &StreamOptions,
) -> Option<StreamEventKind> {
    if options.telephone_event == Some(rtp.payload_type) {
        let new = event_timestamp.replace(rtp.timestamp) != Some(rtp.timestamp);
        return new.then_some(StreamEventKind::TelephoneEvent { timestamp: rtp.timestamp });
    }
    (rtp.marker && !first).then_some(StreamEventKind::Marker)
}

/// The view of a stream before its first packet, `record`, is counted.
fn empty(flow: &Flow, record: &MediaRecord, start: StreamEvent) -> StreamView {
    StreamView {
        flow: *flow,
        first_stamp: record.stamp,
        first_ms: record.at_ms,
        last_stamp: record.stamp,
        last_ms: record.at_ms,
        packets: 0,
        lost: 0,
        payload_types: Vec::new(),
        events: vec![start],
    }
}
