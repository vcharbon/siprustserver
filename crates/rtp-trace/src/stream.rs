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
    /// A silence of the sender of more than this many milliseconds between
    /// two packets of a stream is a [`StreamEventKind::Gap`].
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
    /// The stream takes over its source and destination: every earlier
    /// stream there sent its last packet before this one's first, and
    /// `previous` is the SSRC of the one that sent its last packet latest.
    /// A stream that starts while another runs on the same source and
    /// destination has no change.
    SsrcChange { previous: Ssrc },
    /// A packet after the first with the marker bit set, not a telephone
    /// event.
    Marker,
    /// The first packet of an RFC 4733 event (§2.5.1.2): a packet of the
    /// telephone-event payload type whose timestamp, the event's start,
    /// differs from that of the stream's previous telephone-event packet.
    /// The event's code is in the payload, which a record does not keep.
    TelephoneEvent { timestamp: Timestamp },
    /// The packet ends a silence of the sender of `silent_ms`, more than the
    /// options' gap: the time between the sends of two consecutive packets
    /// of the stream, so a packet lost on the way makes no gap.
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
    /// What became of the packet the event is at.
    pub fate: Fate,
}

/// The RTP packets of one flow seen as one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamView {
    pub flow: Flow,
    pub first_stamp: u64,
    pub first_ms: u64,
    pub last_stamp: u64,
    pub last_ms: u64,
    /// The packets sent: those delivered, lost, refused, sent toward a
    /// released taker and in flight.
    pub packets: u64,
    pub delivered: u64,
    /// The packets the network's loss model discarded.
    pub lost: u64,
    /// The packets the sender's send or the taker's inbox refused.
    pub refused: u64,
    /// The packets sent toward a taker released within the grace
    /// ([`Fate::Released`]).
    pub released: u64,
    /// The packets of no seen fate ([`Fate::InFlight`]): every packet of a
    /// capture's trace.
    pub in_flight: u64,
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
    let mut stopped_last: BTreeMap<(SocketAddr, SocketAddr), (Ssrc, u64)> = BTreeMap::new();
    for view in &mut views {
        let path = (view.flow.from, view.flow.to);
        let latest = stopped_last.get(&path).copied();
        let taken_over = latest.filter(|(_, last_stamp)| *last_stamp < view.first_stamp);
        if let (Some((previous, _)), Some(&start)) = (taken_over, view.events.first()) {
            let change = StreamEvent { kind: StreamEventKind::SsrcChange { previous }, ..start };
            let rest = std::mem::take(&mut view.events).into_iter().skip(1);
            view.events = [start, change].into_iter().chain(rest).collect();
        }
        if latest.is_none_or(|(_, last_stamp)| last_stamp < view.last_stamp) {
            stopped_last.insert(path, (view.flow.ssrc, view.last_stamp));
        }
    }
    views
}

/// `view` with one more packet of fate `fate` counted.
fn count(view: &mut StreamView, fate: Fate) {
    let counter = match fate {
        Fate::Delivered { .. } => &mut view.delivered,
        Fate::Lost => &mut view.lost,
        Fate::Refused => &mut view.refused,
        Fate::Released => &mut view.released,
        Fate::InFlight => &mut view.in_flight,
    };
    *counter = counter.saturating_add(1);
    view.packets = view.packets.saturating_add(1);
}

/// The view of the RTP packets among `records`, or `None` when there is
/// none.
fn stream<'a>(
    flow: &Flow,
    records: impl Iterator<Item = &'a MediaRecord>,
    options: &StreamOptions,
) -> Option<StreamView> {
    let mut view: Option<StreamView> = None;
    let mut last_fate = Fate::InFlight;
    let mut event_timestamp: Option<Timestamp> = None;
    for record in records {
        let Some(rtp) = record.seen.rtp() else { continue };
        let at = |kind| StreamEvent {
            stamp: record.stamp,
            at_ms: record.at_ms,
            kind,
            fate: record.fate,
        };
        let first = view.is_none();
        let v = view.get_or_insert_with(|| empty(flow, record, at(StreamEventKind::Start)));
        count(v, record.fate);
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
        last_fate = record.fate;
    }
    let mut view = view?;
    view.events.push(StreamEvent {
        stamp: view.last_stamp,
        at_ms: view.last_ms,
        kind: StreamEventKind::Stop,
        fate: last_fate,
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
        delivered: 0,
        lost: 0,
        refused: 0,
        released: 0,
        in_flight: 0,
        payload_types: Vec::new(),
        events: vec![start],
    }
}
