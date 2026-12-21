//! A cell's media figures in words, for its lines: counts, milliseconds,
//! bands, stream indices and leg ids, nothing a capture holds.

use pivot_schema::media::Hears;

use super::expected::heard_ms;
use super::figures::{Band, Figures, LegFigures, StreamFigures};
use super::fold::NOT_NEGOTIATED;
use super::report::{KindCount, MediaReport};
use super::voice::Voice;
use crate::spec::{JudgedBy, MediaReplay};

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
    let mode = match media.mode {
        MediaReplay::Shape => {
            "shape mode: each endpoint plays its actor's streams in the capture's \
                               shape and timing"
        }
        MediaReplay::None => "no media replayed",
    };
    let audio = match media.audio {
        Voice::Synthetic => "synthetic",
        Voice::Unstated => "of no stated source",
    };
    let judged = match media.judged_by {
        JudgedBy::Packets => String::new(),
        JudgedBy::Audio => format!(
            "; judged by the audio each listener played out through a buffer of {} ms",
            media.playout_depth_ms.unwrap_or(0)
        ),
    };
    format!("{mode}; the audio is {audio}{frames}{judged}")
}

/// The streams of `figures` their model could not judge, each with why;
/// `None` where it judged every one.
pub(super) fn unverified(figures: &Figures) -> Option<String> {
    let each: Vec<String> = figures
        .streams
        .iter()
        .filter_map(|s| s.unverified.as_ref().map(|why| format!("stream {}: {why}", s.stream)))
        .collect();
    (!each.is_empty()).then(|| format!("media not verified: {}", each.join("; ")))
}

/// One judged stream: where it went, its counts, what its listener missed
/// at its start (the wait for an address and the cut, banded together) and
/// its loss after it; for one not verified, its counts and why.
pub(super) fn stream(s: &StreamFigures) -> String {
    if let Some(why) = &s.unverified {
        return format!(
            "stream {}, leg {}: {} sent, {} counted; not verified: {why}",
            s.stream, s.from_leg, s.sent, s.counted
        );
    }
    let on = s.on_socket.as_ref().map(|on| format!(" on {on:?}")).unwrap_or_default();
    let route = match &s.to_leg {
        Some(to) => format!("leg {} to leg {to}{on}", s.from_leg),
        None if s.listened => format!("leg {}, heard by no endpoint", s.from_leg),
        None => format!("leg {}, no leg of its call has an endpoint in this case", s.from_leg),
    };
    if s.expected != Hears::All {
        let held = match s.expected {
            Hears::Nothing => "to be heard by no one",
            Hears::All | Hears::Any => "shown, not judged",
        };
        return format!(
            "stream {}, {route}, {held}: {} sent, {} counted, {} heard, {} ms",
            s.stream,
            s.sent,
            s.counted,
            s.heard,
            heard_ms(s)
        );
    }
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
    let withheld = match (s.withheld, s.shut_ms) {
        (0, _) => String::new(),
        (n, 0) => {
            format!("; {n} packet(s) withheld while its leg's direction was closed, owed to none")
        }
        (n, shut_ms) => format!(
            "; {n} packet(s) withheld while its leg's direction was closed, {shut_ms} ms of them \
             missed: the system's description alone closed it"
        ),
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
    if leg.kept_out > 0 {
        said.push_str(&format!(
            "; its address translator kept out {} datagram(s) the system sent it",
            leg.kept_out
        ));
    }
    for (socket, packets) in &leg.strangers {
        said.push_str(&format!("; the system sent its stranger {socket:?} {packets} packet(s)"));
    }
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

/// The `media` line of a cell no stream failed: the most missed at a
/// start and the worst loss, the streams not played and how many for a
/// payload type not negotiated, the packets withheld, and each
/// degradation.
pub(super) fn passed(figures: &Figures) -> String {
    let streams = &figures.streams;
    let unplayed: Vec<&str> =
        figures.legs.iter().flat_map(|leg| &leg.unplayed).map(|(_, why)| why.as_str()).collect();
    if streams.is_empty() && unplayed.is_empty() {
        return "no stream was due on a leg while its media went on".into();
    }
    let mut said = if streams.is_empty() {
        "no stream judged".to_string()
    } else {
        let owed = || streams.iter().filter(|s| s.expected == Hears::All);
        let worst_start = owed().map(StreamFigures::start_ms).max().unwrap_or(0);
        let worst_loss = owed().map(StreamFigures::missed_ms).max().unwrap_or(0);
        format!(
            "{} stream(s) judged; the most missed at a start {worst_start} ms, the worst loss \
             after it {worst_loss} ms",
            streams.len()
        )
    };
    if !unplayed.is_empty() {
        let refused = unplayed.iter().filter(|why| why.contains(NOT_NEGOTIATED)).count();
        said.push_str(&format!(
            "; {} stream(s) not played ({refused} for a payload type not negotiated)",
            unplayed.len()
        ));
    }
    let withheld: u64 = streams.iter().filter(|s| s.shut_ms == 0).map(|s| s.withheld).sum();
    if withheld > 0 {
        said.push_str(&format!(
            "; {withheld} packet(s) withheld while a direction was closed, owed to no one"
        ));
    }
    for s in streams {
        if s.cut == Band::Degraded {
            said.push_str(&format!(
                "; degraded: stream {} missed {} ms at its start",
                s.stream,
                s.start_ms()
            ));
        }
        if s.lost == Band::Degraded {
            said.push_str(&format!("; degraded: stream {} lost {} ms", s.stream, s.missed_ms()));
        }
    }
    said
}
