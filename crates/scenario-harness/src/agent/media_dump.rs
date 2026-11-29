//! The media section of a failure dump: each RTP stream of the run on one
//! line, its events under it, then every media packet sent within
//! [`WINDOW_MS`] of the instant the run failed. A run with no media has no
//! media section.

use rtp_trace::{Fate, MediaRecord, MediaTrace, Packet, StreamOptions};

use super::ladder::Parties;
use crate::report::media::{event_label, fate_counts};
use crate::report::wire::format_relative;

/// How far before and after the failure the dump lists packets.
pub(super) const WINDOW_MS: u64 = 100;

/// The lines of the media section of `trace`, its streams read with
/// `options`, stamped relative to `base_ms`, the packets listed around
/// `failed_at_ms`.
pub(super) fn render_media(
    trace: &MediaTrace,
    parties: &Parties,
    options: &StreamOptions,
    base_ms: i64,
    failed_at_ms: u64,
) -> Vec<String> {
    let at = |ms: u64| format_relative(ms as i64 - base_ms);
    let mut lines = Vec::new();
    for stream in trace.streams(options) {
        lines.push(format!(
            "{} → {}  SSRC {:#010x}: {}, {} .. {}",
            parties.label(&stream.flow.from),
            parties.label(&stream.flow.to),
            stream.flow.ssrc.get(),
            fate_counts(&stream),
            at(stream.first_ms),
            at(stream.last_ms),
        ));
        for event in &stream.events {
            lines.push(format!("  [{}] {}", at(event.at_ms), event_label(&stream, event)));
        }
    }
    lines.push(format!(
        "packets sent within {WINDOW_MS} ms of the failure at {}:",
        at(failed_at_ms)
    ));
    let around: Vec<String> = trace
        .around(failed_at_ms, WINDOW_MS, WINDOW_MS)
        .map(|r| format!("  {}", packet_line(r, parties, &at)))
        .collect();
    if around.is_empty() {
        lines.push("  (none)".to_string());
    }
    lines.extend(around);
    lines
}

/// One packet: when and where it was sent, its fields, its fate.
fn packet_line(r: &MediaRecord, parties: &Parties, at: &impl Fn(u64) -> String) -> String {
    let fields = match &r.seen.packet {
        Packet::Rtp(rtp) => format!(
            "RTP SSRC {:#010x} seq {} ts {} PT {}{} payload {} B",
            rtp.ssrc.get(),
            rtp.seq.get(),
            rtp.timestamp.get(),
            rtp.payload_type.get(),
            if rtp.marker { " M" } else { "" },
            rtp.payload_len,
        ),
        Packet::Rtcp(rtcp) => format!(
            "RTCP types {:?} sender {}",
            rtcp.types.shared_port_types().collect::<Vec<_>>(),
            rtcp.sender.map_or_else(|| "none".to_string(), |s| format!("{:#010x}", s.get())),
        ),
        Packet::Unreadable { len } => format!("neither RTP nor RTCP, {len} B"),
    };
    let fate = match r.fate {
        Fate::Delivered { at_ms, .. } => format!("delivered {}", at(at_ms)),
        Fate::InFlight => "no fate seen".to_string(),
        Fate::Lost => "lost".to_string(),
        Fate::Refused => "refused".to_string(),
        Fate::Released => "toward a released taker".to_string(),
    };
    format!(
        "[{}] {} → {}  {fields} hash {:#018x}  {fate}",
        at(r.at_ms),
        parties.label(&r.from),
        parties.label(&r.to),
        r.seen.hash.get(),
    )
}
