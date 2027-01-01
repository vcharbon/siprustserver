//! A shape-mode cell's media judged, and said: `media.json` in the bundle
//! (the figures, the media rules' findings by kind, what the system
//! forwarded per hop) and the cell's media lines.
//!
//! - The media rules run over the trace as a test asserts them, at the real
//!   clock's tolerance (`Tolerance::CAPTURE`), against what the recorded
//!   SIP negotiated (one session per Call-ID), the system's stated ports an
//!   element that does not touch RTP, paired across the legs of each call
//!   from the instant both were stated. Their findings are reported by kind
//!   and the party they charge, and decide nothing.
//! - A cut at the start or a loss after it past the listener quality's
//!   failing threshold fails the cell (a `media-lost` failure, on the
//!   `media` line); a degradation is shown and fails nothing, and so is a
//!   stream no leg of its call has an endpoint to hear. What an authored
//!   case expects beyond it (`expected`) fails the same line.
//! - The figures are the lane's model's: the packet model's
//!   ([`super::figures`]), or the audio model's over them
//!   (`media::audio`). A stream the audio model could not verify fails
//!   nothing, and the `media` line is not checkable, saying why.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use pivot_schema::bundle::{Failure as Finding, RunVerdict};
use pivot_schema::PivotV3;
use rtp_rules::{check, Elements, Formats, Options, Purpose, Report, Signalling, Tolerance};
use rtp_trace::MediaTrace;
use scenario_harness::ListenerQuality;
use serde::{Deserialize, Serialize};

use super::audio::{self, Heard};
use super::digits;
use super::director::LegRun;
use super::expected;
use super::figures::{figures, peers, Band, Figures, StreamFigures};
use super::keep::AudioKept;
use super::leaps;
use super::said;
use super::secure;
use super::summary::{summary, MediaSummary};
use super::voice::Voice;
use crate::spec::{JudgedBy, MediaJudging, MediaReplay};
use crate::verifications::{Answer, Detail, Line};
use crate::Failure;

/// The bundle file holding a cell's media.
pub const FILE: &str = "media.json";

/// The deciding line of a cell's media.
pub const MEDIA: &str = "media";

/// Who answers the media lines.
const SOURCE: &str = "replay";

/// One kind of media rule finding, as the cell counts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindCount {
    pub rule: String,
    pub kind: String,
    /// Whether a test it fails; it decides nothing here.
    pub gates: bool,
    /// `replay` where it charges an endpoint of the replay, `system` where
    /// it charges the system under test.
    pub charged: String,
    pub count: u64,
}

/// What the system did with the packets sent to one of its ports from one
/// source, as the media rules count it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopCount {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub sent: u64,
    pub forwarded: u64,
    pub not_forwarded: u64,
    pub refused: u64,
}

/// The listener quality's thresholds a figure's band is cut at: normal up
/// to `normal_up_to_ms`, failing past `failing_past_ms`, degraded between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    pub normal_up_to_ms: u64,
    pub failing_past_ms: u64,
}

impl Thresholds {
    /// The thresholds of `quality`, in ms.
    pub fn of(quality: ListenerQuality) -> Self {
        let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Self {
            normal_up_to_ms: ms(quality.reported_up_to),
            failing_past_ms: ms(quality.fails_past),
        }
    }
}

/// `media.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaReport {
    /// The lane's media replay the cell played under.
    pub mode: MediaReplay,
    /// The model that judged its streams; absent from a report the packet
    /// model judged.
    #[serde(default, skip_serializing_if = "JudgedBy::is_packets")]
    pub judged_by: JudgedBy,
    /// The playout depth the audio model played each listener out at, in
    /// ms; absent under the packet model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playout_depth_ms: Option<u64>,
    /// Where the audio its endpoints said came from, over its legs.
    pub audio: Voice,
    /// What the figures' bands were cut at; absent from a report that
    /// states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thresholds: Option<Thresholds>,
    pub figures: Figures,
    pub findings: Vec<KindCount>,
    pub hops: Vec<HopCount>,
    /// What the cell kept of what its listeners heard, where its lane asked
    /// for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_kept: Option<AudioKept>,
}

/// The media of `runs` played under `mode` off `trace`, judged by
/// `judging`'s model against `negotiated` (the recorded SIP's sessions and
/// formats) and `document`'s calls: the report, its audio the runs' voice,
/// and a failure for each stream cut or lost past the failing threshold
/// that the model could verify.
pub fn judge(
    mode: MediaReplay,
    judging: MediaJudging,
    trace: &MediaTrace,
    runs: &[LegRun],
    negotiated: Option<(Signalling, Formats)>,
    document: &PivotV3,
) -> (MediaReport, Vec<Finding>) {
    let quality = ListenerQuality::DEFAULT;
    let peers = peers(document);
    let by_packets = figures(trace, runs, &peers, quality);
    let (mut figures, playout_depth_ms) = match judging.by {
        JudgedBy::Packets => (by_packets, None),
        JudgedBy::Audio => {
            let heard = Heard { trace, runs, document, depth: judging.playout_depth };
            let depth_ms = u64::try_from(judging.playout_depth.as_millis()).unwrap_or(u64::MAX);
            (audio::judged(by_packets, heard, &peers, quality), Some(depth_ms))
        }
    };
    figures.streams = figures.streams.into_iter().map(expected::banded).collect();
    let formats = negotiated.as_ref().map_or_else(Formats::rfc3551, |(_, formats)| formats.clone());
    let report = rules(trace, runs, negotiated, document);
    let locals: Vec<SocketAddr> = runs
        .iter()
        .flat_map(LegRun::bound_at)
        .flat_map(|at| [at, SocketAddr::new(at.ip(), at.port().saturating_add(1))])
        .collect();
    let lost: Vec<Finding> =
        figures.streams.iter().flat_map(|stream| failures_of(stream, quality)).collect();
    let unsecured = secure::failures(trace, runs, &lost, quality);
    let unaccounted = figures.unaccounted.iter().map(|u| Finding::MediaUnaccounted {
        stream: u.stream,
        from_leg: u.leg.clone(),
        outcomes: u.outcomes,
    });
    let against = figures.streams.iter().filter_map(|s| expected::heard_against(s, quality));
    let failures = lost
        .into_iter()
        .chain(unaccounted)
        .chain(against)
        .chain(expected::diverted(trace, runs, quality))
        .chain(expected::unplayed(&figures, runs, &peers, document, quality))
        .chain(expected::silent(&figures, runs, &peers, document, quality))
        .chain(leaps::leapt(trace, runs, &formats, quality))
        .chain(digits::misheard(&figures, runs, &peers, document))
        .chain(unsecured)
        .collect();
    let media = MediaReport {
        mode,
        judged_by: judging.by,
        playout_depth_ms,
        audio: Voice::of_cell(runs),
        thresholds: Some(Thresholds::of(quality)),
        figures,
        findings: kinds(&report, &locals),
        hops: report
            .forwarding()
            .iter()
            .map(|((from, to), f)| HopCount {
                from: *from,
                to: *to,
                sent: f.sent,
                forwarded: f.forwarded,
                not_forwarded: f.not_forwarded,
                refused: f.refused,
            })
            .collect(),
        audio_kept: None,
    };
    (media, failures)
}

/// The failures `stream` states: its cut, and its loss, each past
/// `fails_past`; none where no leg of its call has an endpoint to hear it,
/// and none where its model could not verify it.
fn failures_of(stream: &StreamFigures, quality: ListenerQuality) -> Vec<Finding> {
    let fails_past_ms = u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX);
    [(true, stream.start_ms(), stream.cut), (false, stream.missed_ms(), stream.lost)]
        .into_iter()
        .filter(|_| stream.listened && stream.unverified.is_none())
        .filter(|(_, _, band)| *band == Band::Failing)
        .map(|(at_start, lost_ms, _)| Finding::MediaLost {
            stream: stream.stream,
            from_leg: stream.from_leg.clone(),
            to_leg: stream.to_leg.clone(),
            at_start,
            lost_ms,
            fails_past_ms,
        })
        .collect()
}

/// The media rules over `trace`.
fn rules(
    trace: &MediaTrace,
    runs: &[LegRun],
    negotiated: Option<(Signalling, Formats)>,
    document: &PivotV3,
) -> Report {
    checked(trace, negotiated, Tolerance::CAPTURE, elements(runs, document))
}

/// The media rules over `trace` within `tolerance`, the packets out of
/// `elements` held to those into them.
pub(super) fn checked(
    trace: &MediaTrace,
    negotiated: Option<(Signalling, Formats)>,
    tolerance: Tolerance,
    elements: Elements,
) -> Report {
    let (signalling, formats) = match negotiated {
        Some((signalling, formats)) => (Some(signalling), formats),
        None => (None, Formats::rfc3551()),
    };
    let options = Options { purpose: Purpose::Assert, tolerance, formats, signalling, elements };
    check(trace, options)
}

/// The system's stated ports, each pair of a call's caller leg and one of
/// its attempts' legs forwarding to each other from the instant both were
/// stated, RTP with RTP and RTCP with RTCP.
pub(super) fn elements(runs: &[LegRun], document: &PivotV3) -> Elements {
    let by_leg: BTreeMap<&str, &LegRun> = runs.iter().map(|r| (r.plan.leg.as_str(), r)).collect();
    let ports = runs.iter().flat_map(|r| r.stated.iter()).flat_map(|s| [Some(s.rtp), s.rtcp]);
    let mut elements = ports.flatten().fold(Elements::none(), Elements::with_port);
    for call in &document.calls {
        let Some(caller) = by_leg.get(call.caller_leg.as_str()) else { continue };
        for attempt in &call.attempts {
            let Some(called) = by_leg.get(attempt.leg.as_str()) else { continue };
            elements = paired(elements, caller, called);
        }
    }
    elements
}

/// `elements` with `a`'s and `b`'s stated addresses paired, at each instant
/// either side stated one while the other had one.
fn paired(mut elements: Elements, a: &LegRun, b: &LegRun) -> Elements {
    let mut stated: Vec<(u64, bool, usize)> =
        a.stated.iter().enumerate().map(|(i, s)| (s.at_ms, true, i)).collect();
    stated.extend(b.stated.iter().enumerate().map(|(i, s)| (s.at_ms, false, i)));
    stated.sort();
    let (mut on_a, mut on_b) = (None, None);
    for (at_ms, is_a, i) in stated {
        if is_a {
            on_a = a.stated.get(i);
        } else {
            on_b = b.stated.get(i);
        }
        let (Some(sa), Some(sb)) = (on_a, on_b) else { continue };
        elements = elements.with_pair(sa.rtp, sb.rtp, at_ms);
        if let (Some(ra), Some(rb)) = (sa.rtcp, sb.rtcp) {
            elements = elements.with_pair(ra, rb, at_ms);
        }
    }
    elements
}

/// The findings of `report` by kind and the party they charge: `replay`
/// where they charge one of `locals`.
fn kinds(report: &Report, locals: &[SocketAddr]) -> Vec<KindCount> {
    let mut counts: BTreeMap<(String, String, bool, String), u64> = BTreeMap::new();
    for finding in report.findings() {
        let charged = if locals.contains(&finding.charged()) { "replay" } else { "system" };
        let key = (
            finding.rule().token().to_string(),
            finding.kind.name().to_string(),
            finding.gates(),
            charged.to_string(),
        );
        let n = counts.entry(key).or_default();
        *n = n.saturating_add(finding.count);
    }
    counts
        .into_iter()
        .map(|((rule, kind, gates, charged), count)| KindCount {
            rule,
            kind,
            gates,
            charged,
            count,
        })
        .collect()
}

/// Writes `media` into the bundle at `out_dir`.
/// What kept it from being written, where it was not.
pub fn write(out_dir: &Path, media: &MediaReport) -> Result<(), String> {
    let text = serde_json::to_string_pretty(media).map_err(|e| format!("serialize {FILE}: {e}"))?;
    std::fs::write(out_dir.join(FILE), text + "\n").map_err(|e| format!("write {FILE}: {e}"))
}

/// Removes the media report a previous cell left in the bundle at
/// `out_dir`, so that only the cell writing one has media lines.
pub fn clear(out_dir: &Path) -> Result<(), Failure> {
    match std::fs::remove_file(out_dir.join(FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Failure::Environment(format!("remove a previous {FILE}: {e}"))),
    }
}

/// The media report the bundle at `out_dir` holds, `None` where its cell
/// replayed no media or the file does not read.
pub fn read(out_dir: &Path) -> Option<MediaReport> {
    let text = std::fs::read_to_string(out_dir.join(FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// The media lines of the cell at `out_dir` whose verdict is `verdict`:
/// `media`, failing on each `media-lost` failure, then informative ones:
/// the mode, each stream played, each leg, the rules' findings. None where
/// the cell replayed no media.
pub fn lines_in(out_dir: &Path, verdict: &RunVerdict) -> Vec<Line> {
    let Some(media) = read(out_dir) else { return Vec::new() };
    let mut lines = vec![deciding(&media, verdict), informative("media-mode", said::mode(&media))];
    lines
        .extend(media.figures.streams.iter().map(|s| informative("media-stream", said::stream(s))));
    lines.extend(media.figures.legs.iter().map(|leg| informative("media-leg", said::leg(leg))));
    lines.push(informative("media-rules", said::rules(&media.findings)));
    lines
}

fn line(name: &str, answer: Answer, message: String) -> Line {
    Line {
        name: name.into(),
        source: SOURCE.into(),
        answer,
        message: Some(message),
        detail: None,
        informative: false,
        waived: false,
    }
}

fn informative(name: &str, message: String) -> Line {
    Line { informative: true, ..line(name, Answer::Pass, message) }
}

/// Whether `failure` is the cell's media's: a stream lost, one with no
/// outcome or several, or what an authored case expects and did not get.
pub fn is_media(failure: &Finding) -> bool {
    matches!(
        failure,
        Finding::MediaLost { .. }
            | Finding::MediaUnaccounted { .. }
            | Finding::MediaHeard { .. }
            | Finding::MediaDiverted { .. }
            | Finding::MediaLeapt { .. }
            | Finding::MediaEventLost { .. }
            | Finding::MediaEventExtra { .. }
            | Finding::MediaSilent { .. }
            | Finding::MediaNotSecured { .. }
            | Finding::MediaStillSecured { .. }
            | Finding::MediaKeyRefused { .. }
    )
}

/// The `media` line: failing where the verdict holds a media failure
/// ([`is_media`]), naming the first and how many more; else not checkable
/// where a stream's model could not verify it, naming each and why; else a
/// pass saying the worst figures and each degradation. Its detail sums the
/// media up ([`summary`]) on each answer, where a stream had a leg to hear
/// it, the band failing on a failing line.
fn deciding(media: &MediaReport, verdict: &RunVerdict) -> Line {
    let summed = summary(&media.figures);
    let lost: Vec<(usize, &Finding)> =
        verdict.failures.iter().enumerate().filter(|(_, f)| is_media(f)).collect();
    if let Some((_, first)) = lost.first() {
        let more = match lost.len() {
            1 => String::new(),
            n => format!(" (and {} more)", n - 1),
        };
        let detail = Detail {
            failures: lost.iter().map(|(at, _)| *at).collect(),
            media: summed.map(MediaSummary::failed),
            ..Default::default()
        };
        return Line {
            detail: Some(detail),
            ..line(MEDIA, Answer::Fail, format!("{first}{more}"))
        };
    }
    if let Some(why) = said::unverified(&media.figures) {
        return Line {
            detail: summed.map(|media| Detail { media: Some(media), ..Default::default() }),
            ..line(MEDIA, Answer::NotCheckable, why)
        };
    }
    Line {
        detail: summed.map(|media| Detail { media: Some(media), ..Default::default() }),
        ..line(MEDIA, Answer::Pass, said::passed(&media.figures))
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
