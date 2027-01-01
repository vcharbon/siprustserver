//! The media measure of what the rules count rather than gate (ADR-0082
//! §11): per flow, the packets an element owed and kept, and a sender's
//! media before its description, each a time of a stream its taker did not
//! get, the stream's own packet time each, judged against the run's
//! [`ListenerQuality`]. What an element kept before the first packet of the
//! flow it forwarded is a cut at the start, what it kept after it a loss in
//! the middle; early media is a cut at the start. The cut and the loss in
//! the middle of a flow are two findings of its rule, each with a shape of
//! its own ([`CUT_AT_START`], [`LOST_IN_MIDDLE`]), so a waiver of the one
//! never covers the other; each is charged as the rules charge the flow. A
//! finding the measure passes is shown, its figures in the report.

use std::net::SocketAddr;
use std::time::Duration;

use media_harness::player::PTIME;
use rtp_rules::{Finding, KeptFlow, Kind, Report};
use rtp_trace::Flow;
use rtp_wire::Ssrc;
use sip_net_testkit::RfcFinding;

use super::voice::{Level, ListenerQuality, Measured, Verdict};
use super::waiver::{MediaShape, CUT_AT_START, LOST_IN_MIDDLE};

/// One figure the measure judged: the finding that states it, advisory
/// unless the measure fails it, and the shape a waiver of its rule matches.
pub(super) struct Judged {
    pub finding: RfcFinding,
    shape: MediaShape<'static>,
}

impl Judged {
    /// The shape a waiver of the flow's rule matches: its kind, its stream
    /// and, for a cut, the instant its last packet reached the element.
    pub(super) fn shape(&self) -> MediaShape<'static> {
        self.shape
    }
}

/// A cut waiver's stream (`None`: any) and the trace's instant up to which,
/// inclusive, the packets of the cut it covers reached the element.
pub(super) type CutBound = (Option<u32>, u64);

/// The time of `packets` packets of the flow from `from` to `to` on the
/// stream `ssrc`: its own packet time as `report` reads it, else the
/// harness's player's.
fn time_of(
    report: &Report,
    (from, to, ssrc): (SocketAddr, SocketAddr, Option<Ssrc>),
    packets: u64,
) -> Duration {
    let flow = ssrc.map(|ssrc| Flow { from, to, ssrc });
    let packet_time = flow.and_then(|flow| report.packet_time(&flow)).unwrap_or(PTIME);
    packet_time.saturating_mul(u32::try_from(packets).unwrap_or(u32::MAX))
}

/// The measure of each flow `report` counts rather than gates, against
/// `quality`: each flow into an element it kept a packet it owed of, then
/// each flow of media before its sender's description. A flow's cut is
/// split at the latest of the `bounds` naming its stream: the packets that
/// reached the element by it are one figure, those that reached it after
/// it another.
pub(super) fn measure(
    report: &Report,
    quality: &ListenerQuality,
    bounds: &[CutBound],
) -> Vec<Judged> {
    let kept = report.kept().iter().flat_map(|flow| kept(report, flow, quality, bounds));
    let early = report.findings().iter().filter(|f| f.kind == Kind::BeforeDescription);
    kept.chain(early.map(|f| before(report, f, quality))).collect()
}

/// The flow into an element of `kept`, charged to the element's port: its
/// cut at the start where it kept any before the first it forwarded, split
/// at the latest of the `bounds` on its stream, and its loss in the middle
/// where it kept any after.
fn kept(
    report: &Report,
    ((from, port, ssrc), kept): &KeptFlow,
    quality: &ListenerQuality,
    bounds: &[CutBound],
) -> Vec<Judged> {
    let time = |packets| time_of(report, (*from, *port, *ssrc), packets);
    let measured = Measured {
        cut: time(kept.at_start),
        middle: time(kept.in_middle),
        owed: time(kept.past_start),
        longest: Some(time(kept.longest)),
    };
    let stream = ssrc.map(|s| format!(" SSRC {:#010x}", s.get())).unwrap_or_default();
    let flow = format!("{from} → {port}{stream}");
    let ends = || (port.to_string(), from.to_string());
    let ssrc = ssrc.map(|s| s.get());
    let bound =
        bounds.iter().filter(|(on, _)| on.is_none_or(|on| Some(on) == ssrc)).map(|b| b.1).max();
    let (by, after): (Vec<u64>, Vec<u64>) =
        kept.cut_arrived_ms.iter().partition(|at| bound.is_none_or(|bound| **at <= bound));
    let parts = [
        (by, "before the first it forwarded".to_string()),
        (
            after,
            match bound {
                Some(bound) => {
                    format!("arrived after {bound} ms, the bound of the waiver of its cut")
                }
                None => String::new(),
            },
        ),
    ];
    let mut judged = Vec::new();
    for (arrived, what) in parts.into_iter().filter(|(arrived, _)| !arrived.is_empty()) {
        let count = u64::try_from(arrived.len()).unwrap_or(u64::MAX);
        let cut = Measured { cut: time(count), ..measured };
        let figure =
            format!("{CUT_AT_START}: {flow}: kept {count} owed {what}; {}", cut.cut_figure());
        let arrived_until_ms = arrived.last().copied();
        let shape = MediaShape { kind: CUT_AT_START, ssrc, arrived_until_ms, seen_at_ms: None };
        let verdict = quality.judge_cut(&cut);
        judged.push(stated(
            Kind::PassThroughNotForwarded,
            ends(),
            shape,
            verdict.detail_of(figure),
        ));
    }
    if kept.in_middle > 0 {
        let figure = format!(
            "{LOST_IN_MIDDLE}: {flow}: kept {} owed of the {} past the cut; {}",
            kept.in_middle,
            kept.past_start,
            measured.middle_figures()
        );
        let verdict = quality.judge_middle(&measured);
        judged.push(stated(
            Kind::PassThroughNotForwarded,
            ends(),
            MediaShape { kind: LOST_IN_MIDDLE, ssrc, arrived_until_ms: None, seen_at_ms: None },
            verdict.detail_of(figure),
        ));
    }
    judged
}

/// The flow of media before its sender's description of `finding`,
/// charged to its sender: a cut at the start.
fn before(report: &Report, finding: &Finding, quality: &ListenerQuality) -> Judged {
    let flow = (finding.from, finding.to, finding.ssrc);
    let measured = Measured { cut: time_of(report, flow, finding.count), ..Measured::default() };
    let stream = finding.ssrc.map(|s| format!(" SSRC {:#010x}", s.get())).unwrap_or_default();
    let figure = format!(
        "{CUT_AT_START}: {} → {}{stream}: {} (×{}); {}",
        finding.from,
        finding.to,
        finding.fact,
        finding.count,
        measured.cut_figure()
    );
    let ends = (finding.from.to_string(), finding.to.to_string());
    let verdict = quality.judge_cut(&measured);
    let ssrc = finding.ssrc.map(|s| s.get());
    let shape = MediaShape { kind: CUT_AT_START, ssrc, arrived_until_ms: None, seen_at_ms: None };
    stated(Kind::BeforeDescription, ends, shape, verdict.detail_of(figure))
}

/// The finding of `kind`'s rule charged to the first of `ends`, its shape
/// `shape`, stating `verdict` and its detail.
fn stated(
    kind: Kind,
    (charged, counterpart): (String, String),
    shape: MediaShape<'static>,
    (verdict, detail): (Verdict, String),
) -> Judged {
    let rule = kind.rule();
    let finding = RfcFinding {
        rule: rule.token().to_string(),
        lane: charged.clone(),
        detail: format!("{detail} ({})", rule.reference()),
        advisory: verdict.level != Level::Fails,
        offending: None,
        charged: Some(charged),
        counterpart: Some(counterpart),
        at_ms: None,
    };
    Judged { finding, shape }
}

/// The panic text of a run the media measure fails: a first line naming
/// the first rule and the party it charges, then one line per figure that
/// fails, each with its threshold.
pub(super) fn render_measure_panic(name: &str, failing: &[(RfcFinding, Option<String>)]) -> String {
    let head = |(f, party): &(RfcFinding, Option<String>)| {
        format!("{} measured (charged to {})", f.rule, party.as_deref().unwrap_or("no party"))
    };
    let more = match failing.len() {
        0 | 1 => String::new(),
        n => format!(" (and {} more figure(s))", n - 1),
    };
    let first = failing.first().map(head).unwrap_or_default();
    let lines: Vec<String> =
        failing.iter().map(|g| format!("  • {}: {}", head(g), g.0.detail)).collect();
    format!(
        "red because the media measure failed: {first}{more}\n[{name}] what the media rules count \
         rather than gate went past what the run's measure accepts (Harness::measure_quality):\n{}",
        lines.join("\n"),
    )
}

#[cfg(test)]
mod tests {
    use rtp_rules::{check, Options};
    use rtp_trace::MediaTrace;

    use super::*;

    #[test]
    fn a_flow_that_states_no_step_counts_the_players_packet_time() {
        let report = check(&MediaTrace::default(), Options::assert_exact());
        let from = "192.0.2.10:49170".parse().unwrap();
        let to = "203.0.113.1:30000".parse().unwrap();
        let flow = (from, to, Some(Ssrc::new(0x1234)));
        assert_eq!(time_of(&report, flow, 1), PTIME);
        assert_eq!(time_of(&report, flow, 3), PTIME * 3);
    }
}
