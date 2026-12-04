//! The media measure of what the rules count rather than gate (ADR-0072
//! §11): per flow, the packets an element owed and kept, and a sender's
//! media before its description, each a time of a stream its taker did not
//! get, a packet time each, judged against the run's
//! [`ListenerQuality`]. What an element kept before the first packet of the
//! flow it forwarded is a cut at the start, what it kept after it a loss in
//! the middle; early media is a cut at the start. A flow the measure fails
//! is a finding of its rule, charged as the rules charge it and waived as
//! they are; a flow it passes is shown, its figures in the report.

use std::time::Duration;

use media_harness::player::PTIME;
use rtp_rules::{Finding, KeptFlow, Kind, Report};
use sip_net_testkit::RfcFinding;

use super::voice::{Level, ListenerQuality, Measured};
use super::waiver::MediaShape;

/// One flow the measure judged: the finding that states it, advisory
/// unless the measure fails it, and the shape a waiver of its rule matches.
pub(super) struct Judged {
    pub finding: RfcFinding,
    shape: (&'static str, Option<u32>),
}

impl Judged {
    /// The shape a waiver of the flow's rule matches: its kind and stream.
    pub(super) fn shape(&self) -> MediaShape<'static> {
        MediaShape { kind: self.shape.0, ssrc: self.shape.1 }
    }
}

/// The time of `packets` packets.
fn packets(packets: u64) -> Duration {
    PTIME.saturating_mul(u32::try_from(packets).unwrap_or(u32::MAX))
}

/// The measure of each flow `report` counts rather than gates, against
/// `quality`: each flow into an element it kept a packet it owed of, then
/// each flow of media before its sender's description.
pub(super) fn measure(report: &Report, quality: &ListenerQuality) -> Vec<Judged> {
    let kept = report.kept().iter().map(|flow| kept(flow, quality));
    let early = report.findings().iter().filter(|f| f.kind == Kind::BeforeDescription);
    kept.chain(early.map(|f| before(f, quality))).collect()
}

/// The flow into an element of `kept`, charged to the element's port.
fn kept(((from, port, ssrc), kept): &KeptFlow, quality: &ListenerQuality) -> Judged {
    let measured = Measured {
        cut: packets(kept.at_start),
        middle: packets(kept.in_middle),
        owed: packets(kept.past_start),
        longest: Some(packets(kept.longest)),
    };
    let stream = ssrc.map(|s| format!(" SSRC {:#010x}", s.get())).unwrap_or_default();
    let reached = kept.at_start.saturating_add(kept.past_start);
    let figure = format!(
        "not-forwarded: {from} → {port}{stream}: kept {} of the {reached} packets that reached it owed or forwarded; {}",
        kept.at_start.saturating_add(kept.in_middle),
        measured.figures()
    );
    let ends = (port.to_string(), from.to_string());
    let stated = (figure, measured, ssrc.map(|s| s.get()));
    judge(Kind::PassThroughNotForwarded, ends, stated, quality)
}

/// The flow of media before its sender's description of `finding`,
/// charged to its sender.
fn before(finding: &Finding, quality: &ListenerQuality) -> Judged {
    let measured = Measured {
        cut: packets(finding.count),
        longest: Some(Duration::ZERO),
        ..Measured::default()
    };
    let stream = finding.ssrc.map(|s| format!(" SSRC {:#010x}", s.get())).unwrap_or_default();
    let figure = format!(
        "before: {} (×{}), {} → {}{stream}; {}",
        finding.fact,
        finding.count,
        finding.from,
        finding.to,
        measured.figures()
    );
    let ends = (finding.from.to_string(), finding.to.to_string());
    let stated = (figure, measured, finding.ssrc.map(|s| s.get()));
    judge(Kind::BeforeDescription, ends, stated, quality)
}

/// The flow of `kind` between the charged address and its counterpart,
/// its `figure` stating what was `measured` on the stream `ssrc`, judged
/// against `quality`.
fn judge(
    kind: Kind,
    (charged, counterpart): (String, String),
    (figure, measured, ssrc): (String, Measured, Option<u32>),
    quality: &ListenerQuality,
) -> Judged {
    let verdict = quality.judge(&measured);
    let rule = kind.rule();
    let finding = RfcFinding {
        rule: rule.token().to_string(),
        lane: charged.clone(),
        detail: format!("{} ({})", verdict.detail(figure), rule.reference()),
        advisory: verdict.level != Level::Fails,
        offending: None,
        charged: Some(charged),
        counterpart: Some(counterpart),
    };
    Judged { finding, shape: (kind.name(), ssrc) }
}

/// The panic text of a run the media measure fails: a first line naming
/// the first rule and the party it charges, then one line per flow.
pub(super) fn render_measure_panic(name: &str, failing: &[(RfcFinding, Option<String>)]) -> String {
    let head = |(f, party): &(RfcFinding, Option<String>)| {
        format!("{} measured (charged to {})", f.rule, party.as_deref().unwrap_or("no party"))
    };
    let more = match failing.len() {
        0 | 1 => String::new(),
        n => format!(" (and {} more flow(s))", n - 1),
    };
    let first = failing.first().map(head).unwrap_or_default();
    let lines: Vec<String> =
        failing.iter().map(|g| format!("  • {}: {}", head(g), g.0.detail)).collect();
    format!(
        "red because the media measure failed: {first}{more}\n[{name}] what the media rules count \
         rather than gate went past what the run's measure accepts (Harness::listener_quality):\n{}",
        lines.join("\n"),
    )
}
