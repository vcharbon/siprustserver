//! The media plane of a run's ladder: each RTP stream of the run's media
//! trace as the media rows of its events, from the sender's lane to the
//! taker's, at the stamp and instant of each event's packet, so the rows sit
//! between the SIP messages they happened between. The rows of one stream
//! share a `conn`, which the HTML joins with one bar. A run with no media adds
//! no row and no lane.

use std::net::SocketAddr;

use layer_harness::Lane as RecLane;
use rtp_trace::{Fate, Flow, StreamEvent, StreamEventKind, StreamView};
use seq_report::{format_relative, Lane, LaneKind, MediaFate, RowKind, SeqDoc, SeqRow};

/// `doc` with the stream events of `streams` drawn on it: the rows, and any
/// lane they need that the doc did not declare.
pub fn with_streams(mut doc: SeqDoc, streams: &[StreamView], rec_lanes: &[RecLane]) -> SeqDoc {
    for stream in streams {
        let from = media_lane(&mut doc, stream.flow.from, rec_lanes);
        let to = media_lane(&mut doc, stream.flow.to, rec_lanes);
        let conn = stream_key(&stream.flow);
        for event in &stream.events {
            doc.rows.push(SeqRow {
                at_ms: event.at_ms as i64,
                seq: event.stamp,
                from: from.clone(),
                to: Some(to.clone()),
                label: event_label(stream, event),
                detail: Some(stream_detail(stream)),
                conn: Some(conn.clone()),
                kind: RowKind::Media { fate: row_fate(event.fate) },
            });
        }
    }
    doc
}

/// The row's fate of a packet of fate `fate`.
fn row_fate(fate: Fate) -> MediaFate {
    match fate {
        Fate::Delivered { .. } => MediaFate::Delivered,
        Fate::Lost => MediaFate::Lost,
        Fate::Refused => MediaFate::Refused,
        Fate::Released => MediaFate::Released,
        Fate::InFlight => MediaFate::InFlight,
    }
}

/// The packets of `stream` and the count of each fate it met, delivery
/// first, a fate no packet met left out: `12 packets: 10 delivered, 2
/// lost`.
pub(crate) fn fate_counts(stream: &StreamView) -> String {
    let counts = [
        (stream.delivered, "delivered"),
        (stream.lost, "lost"),
        (stream.refused, "refused"),
        (stream.released, "toward a released taker"),
        (stream.in_flight, "with no fate seen"),
    ];
    let met: Vec<String> =
        counts.iter().filter(|(n, _)| *n > 0).map(|(n, fate)| format!("{n} {fate}")).collect();
    format!("{} packets: {}", stream.packets, met.join(", "))
}

/// What tells a stream's rows from every other stream's: its flow.
fn stream_key(flow: &Flow) -> String {
    format!("rtp {} > {} ssrc {:#010x}", flow.from, flow.to, flow.ssrc.get())
}

/// The caption of `event`, named by its stream's SSRC.
pub(crate) fn event_label(stream: &StreamView, event: &StreamEvent) -> String {
    let ssrc = format!("RTP {:#010x}", stream.flow.ssrc.get());
    match event.kind {
        StreamEventKind::Start => format!("{ssrc} start · PT {}", payload_types(stream)),
        StreamEventKind::SsrcChange { previous } => {
            format!("{ssrc} SSRC change from {:#010x}", previous.get())
        }
        StreamEventKind::Marker => format!("{ssrc} marker"),
        StreamEventKind::TelephoneEvent { timestamp } => {
            format!("{ssrc} RFC 4733 event at timestamp {}", timestamp.get())
        }
        StreamEventKind::Gap { silent_ms } => format!("{ssrc} gap of {silent_ms} ms"),
        StreamEventKind::Stop => format!(
            "{ssrc} stop · {}, over {}",
            fate_counts(stream),
            format_relative(stream.last_ms.saturating_sub(stream.first_ms) as i64),
        ),
    }
}

/// The stream's payload types, comma-separated, in order of first use.
fn payload_types(stream: &StreamView) -> String {
    stream.payload_types.iter().map(|pt| pt.get().to_string()).collect::<Vec<_>>().join(", ")
}

/// The detail of every row of `stream`: its flow and its figures.
fn stream_detail(stream: &StreamView) -> String {
    format!(
        "stream {} → {}, SSRC {:#010x}\n{}\npayload types {}\nevents {}\n",
        stream.flow.from,
        stream.flow.to,
        stream.flow.ssrc.get(),
        fate_counts(stream),
        payload_types(stream),
        stream.events.len(),
    )
}

/// The lane of `addr`: the doc's lane of that id, else the recorder's lane
/// at that address, else a lane declared for the bare address.
fn media_lane(doc: &mut SeqDoc, addr: SocketAddr, rec_lanes: &[RecLane]) -> String {
    let bare = addr.to_string();
    if doc.lanes.iter().any(|l| l.id == bare) {
        return bare;
    }
    let registered = rec_lanes.iter().find(|l| l.addr == addr);
    if let Some(lane) = registered.filter(|l| doc.lanes.iter().any(|d| d.id == l.key)) {
        return lane.key.clone();
    }
    let label = registered
        .and_then(|l| l.names.first())
        .map_or_else(|| bare.clone(), |name| format!("{name} ({addr})"));
    doc.lanes.push(Lane::new(bare.clone(), label, LaneKind::Ua));
    bare
}
