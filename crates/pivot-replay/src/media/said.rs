//! A cell's media figures in words, for its lines: counts, milliseconds,
//! bands, stream indices and leg ids, nothing a capture holds.

use super::figures::{Band, LegFigures, StreamFigures};
use super::report::{KindCount, MediaReport};

fn band(band: Band) -> &'static str {
    match band {
        Band::Normal => "normal",
        Band::Degraded => "degraded",
        Band::Failing => "failing",
    }
}

/// The mode line, saying how many streams carried opaque frames.
pub(super) fn mode(media: &MediaReport) -> String {
    let opaque = media.figures.streams.iter().filter(|s| s.opaque).count();
    let frames = match opaque {
        0 => String::new(),
        n => format!(
            "; {n} stream(s) of G.729 carry opaque frames of its size and timing, their audio not \
             judged"
        ),
    };
    format!(
        "{} mode: each endpoint plays its actor's streams in the capture's shape and timing; the \
         audio is {}{frames}",
        media.mode, media.audio
    )
}

/// One judged stream: where it went, its counts, what its listener missed
/// at its start (the wait for an address and the cut, banded together) and
/// its loss after it.
pub(super) fn stream(s: &StreamFigures) -> String {
    let route = match &s.to_leg {
        Some(to) => format!("leg {} to leg {to}", s.from_leg),
        None if s.listened => format!("leg {}, heard by no endpoint", s.from_leg),
        None => format!("leg {}, no leg of its call has an endpoint in this case", s.from_leg),
    };
    let payload = if s.opaque { " (opaque G.729 frames)" } else { "" };
    let parts = if s.played {
        format!(
            "waited {} ms past its due instant for an address, then cut {} ms",
            s.waited_ms, s.cut_ms
        )
    } else {
        format!(
            "never played: the system stated no address on its leg before its media ended, and it \
             owed {} ms while it waited",
            s.waited_ms
        )
    };
    let unheard = if s.unheard { ", unheard: its listener heard none of it" } else { "" };
    let withheld = match s.withheld {
        0 => String::new(),
        n => format!("; {n} packet(s) withheld while its leg's direction was closed, owed to none"),
    };
    format!(
        "stream {}{payload}, {route}: {} sent, {} counted, {} heard; missed at the start {} ms \
         ({}{unheard}): {parts}; lost after it {} ms ({}){withheld}",
        s.stream,
        s.sent,
        s.counted,
        s.heard,
        s.start_ms(),
        band(s.cut),
        s.lost_ms,
        band(s.lost)
    )
}

/// One leg's endpoint: what it sent and heard against what the capture
/// shows the system sending, and what it did not play.
pub(super) fn leg(leg: &LegFigures) -> String {
    let mut said = format!(
        "leg {}: sent {}, heard {} from {} source(s), {} of them the system's own; the system \
         stated {} address(es); the capture shows the system sending {} stream(s), {} packet(s)",
        leg.leg,
        leg.sent,
        leg.heard,
        leg.heard_streams,
        leg.heard_foreign,
        leg.stated.len(),
        leg.reference_streams,
        leg.reference_packets
    );
    for (index, why) in &leg.unplayed {
        said.push_str(&format!("; stream {index} not played: {why}"));
    }
    for index in &leg.ended_before {
        said.push_str(&format!("; stream {index} not played: the dialog ended before it was due"));
    }
    for (later, earlier) in &leg.replaced {
        said.push_str(&format!("; stream {later} replaced stream {earlier} before its end"));
    }
    said
}

/// The media rules' findings by kind.
pub(super) fn rules(findings: &[KindCount]) -> String {
    if findings.is_empty() {
        return "media rules: no finding".into();
    }
    let kinds: Vec<String> = findings
        .iter()
        .map(|k| {
            let weight = if k.gates { "a test's breach" } else { "a note" };
            format!("{} {} x{} ({}, {weight})", k.rule, k.kind, k.count, k.charged)
        })
        .collect();
    format!("media rules, informative: {}", kinds.join(", "))
}

/// The `media` line of a cell no stream failed: the worst cut and loss,
/// and each degradation.
pub(super) fn passed(streams: &[StreamFigures]) -> String {
    if streams.is_empty() {
        return "no stream was due on a leg while its media went on".into();
    }
    let worst_start = streams.iter().map(StreamFigures::start_ms).max().unwrap_or(0);
    let worst_loss = streams.iter().map(|s| s.lost_ms).max().unwrap_or(0);
    let mut said = format!(
        "{} stream(s) judged; the most missed at a start {worst_start} ms, the worst loss after \
         it {worst_loss} ms",
        streams.len()
    );
    for s in streams {
        if s.cut == Band::Degraded {
            said.push_str(&format!(
                "; degraded: stream {} missed {} ms at its start",
                s.stream,
                s.start_ms()
            ));
        }
        if s.lost == Band::Degraded {
            said.push_str(&format!("; degraded: stream {} lost {} ms", s.stream, s.lost_ms));
        }
    }
    said
}
