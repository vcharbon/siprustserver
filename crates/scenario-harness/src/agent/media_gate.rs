//! The media rules at a run's end: the run's media trace checked against
//! the rules inside each flow and, where its SIP negotiated its media,
//! against that signalling; the gating findings join the RFC audit's waiver
//! set and fail the run as its findings do. What the rules count rather
//! than gate is measured (`media_measure`), and a flow the measure fails
//! fails the run after the gating findings. A run with no media plane reads
//! no SIP for it and checks nothing.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;

use layer_harness::{Recorder, Stamped};
use rtp_rules::{check, Elements, Finding, Hop, Options, Purpose, Tolerance};
use rtp_trace::{MediaTrace, StreamOptions};
use sip_net_testkit::{RfcFinding, SignalingNetworkEvent};

use super::harness::element_binds::SharedElementPorts;
use super::media_measure::{measure, render_measure_panic, CutBound, Judged};
use super::media_signalling::negotiated;
use super::run_guards::{addr_names, sut_names};
use super::voice::ListenerQuality;
use super::waiver::{apply_media_waivers, MediaShape, WaiverState};

/// The media rules' outcome over one run.
pub(super) struct MediaGate {
    pub trace: MediaTrace,
    /// Every finding, advisory ones included.
    pub findings: Vec<Finding>,
    /// What became of the packets sent to each element, per hop in.
    pub forwarding: Vec<Hop>,
    /// The gating findings no waiver covers, each with the party it charges.
    pub gating: Vec<(RfcFinding, Option<String>)>,
    /// The measure of each flow the rules count rather than gate, one
    /// finding per flow, advisory unless the measure fails it.
    pub measured: Vec<RfcFinding>,
    /// The flows the measure fails that no waiver covers, each with the
    /// party it charges.
    pub measure_failing: Vec<(RfcFinding, Option<String>)>,
    /// Per rule, the findings charged to the SUT a waiver covered.
    pub waived_sut: BTreeMap<String, usize>,
}

impl MediaGate {
    /// The failure of the run named `name`: the gating findings first, then
    /// the flows the measure fails; `None` when neither fails it.
    pub(super) fn failure(&self, name: &str) -> Option<String> {
        if !self.gating.is_empty() {
            return Some(render_media_panic(name, &self.gating));
        }
        (!self.measure_failing.is_empty())
            .then(|| render_measure_panic(name, &self.measure_failing))
    }

    /// The lines the run named `name` prints of the flows the measure
    /// passes: a figure per flow, a degradation or a waiver marked.
    pub(super) fn passing_lines(&self, name: &str) -> Vec<String> {
        let passing = self.measured.iter().filter(|f| f.advisory);
        passing.map(|f| format!("[{name}] media measure: {}", f.detail)).collect()
    }
}

/// What a run's media is checked with as the run sets it, shared by the
/// harness's `finish` and its Drop backstop.
#[derive(Clone, Default)]
pub(super) struct MediaSetup {
    /// The tolerance the rules check with; exact by default.
    pub tolerance: Rc<Cell<Tolerance>>,
    /// How the run's RTP streams are read: its telephone-event payload
    /// type.
    pub streams: Rc<Cell<StreamOptions>>,
    /// The ports bound through each media element, and their pairs.
    pub elements: SharedElementPorts,
}

impl MediaSetup {
    /// What the run's media is checked with now.
    pub(super) fn checked(&self) -> Checked {
        let (elements, element_names) = {
            let ports = self.elements.lock().unwrap_or_else(|e| e.into_inner());
            (ports.elements(), ports.names().clone())
        };
        Checked {
            tolerance: self.tolerance.get(),
            streams: self.streams.get(),
            elements,
            element_names,
        }
    }
}

/// What a run's media is checked with.
pub(super) struct Checked {
    pub tolerance: Tolerance,
    /// Its telephone-event payload type, beside those its signalling binds.
    pub streams: StreamOptions,
    /// The elements that do not touch RTP.
    pub elements: Elements,
    /// The name of the element each of their ports belongs to.
    pub element_names: BTreeMap<SocketAddr, String>,
}

/// The media rules over the run `recorder` recorded, its SIP `events`
/// read for the signalling, as `checked` says, measuring what they count
/// rather than gate against `quality`; `None` for a run that recorded no
/// media. A finding on an element's copy alone is charged to the element
/// by its name, which a waiver names to cover it; so is a flow the measure
/// fails.
pub(super) fn media_gate(
    recorder: &Recorder,
    events: &[Stamped<SignalingNetworkEvent>],
    (checked, quality): (Checked, ListenerQuality),
    waivers: &[WaiverState],
) -> Option<MediaGate> {
    let Checked { tolerance, streams, elements, element_names } = checked;
    let trace = sip_net_testkit::media_trace(recorder);
    if trace.is_empty() {
        return None;
    }
    let (signalling, formats) = match negotiated(&sip_net_testkit::audit_wire_entries(events)) {
        Some((signalling, formats)) => (Some(signalling), formats),
        None => (None, rtp_rules::Formats::rfc3551()),
    };
    let formats = match streams.telephone_event {
        Some(pt) => formats.with_telephone_event(pt, 8000),
        None => formats,
    };
    let options = Options { purpose: Purpose::Measure, tolerance, formats, signalling, elements };
    let report = check(&trace, options);
    let bounds: Vec<CutBound> =
        waivers.iter().filter_map(|w| Some((w.scope.ssrc, w.scope.cut_until_ms?))).collect();
    let judged = measure(&report, &quality, &bounds);
    let findings = report.findings().to_vec();
    let forwarding = report.forwarding().to_vec();
    let as_rfc: Vec<RfcFinding> = findings.iter().map(rfc_finding).collect();
    let mut names = addr_names(recorder);
    let mut sut: HashSet<String> = sut_names(recorder);
    for (port, name) in element_names {
        sut.insert(name.clone());
        names.insert(port, name);
    }
    let shapes: Vec<MediaShape> = findings
        .iter()
        .map(|f| MediaShape {
            kind: f.kind.name(),
            ssrc: f.ssrc.map(|s| s.get()),
            arrived_until_ms: None,
            seen_at_ms: Some(f.at_ms),
        })
        .collect();
    let waived = apply_media_waivers(&as_rfc, &shapes, waivers, &names, &sut);
    let measured: Vec<RfcFinding> = judged.iter().map(|j| j.finding.clone()).collect();
    let measured_shapes: Vec<MediaShape> = judged.iter().map(Judged::shape).collect();
    let measure_waived = apply_media_waivers(&measured, &measured_shapes, waivers, &names, &sut);
    let failing: Vec<&RfcFinding> = measure_waived.gating.iter().map(|(f, _)| f).collect();
    let measured = measured.iter().map(|f| marked_waived(f, &failing)).collect();
    let mut waived_sut = waived.sut;
    for (rule, n) in measure_waived.sut {
        let count = waived_sut.entry(rule).or_default();
        *count = count.saturating_add(n);
    }
    Some(MediaGate {
        trace,
        findings,
        forwarding,
        gating: waived.gating,
        measured,
        measure_failing: measure_waived.gating,
        waived_sut,
    })
}

/// The measure's `finding`, marked waived and advisory where it fails the
/// measure and is not among the `failing` no waiver covers, as the listener
/// judgement marks a waived failure.
fn marked_waived(finding: &RfcFinding, failing: &[&RfcFinding]) -> RfcFinding {
    if finding.advisory || failing.contains(&finding) {
        return finding.clone();
    }
    let detail = format!("waived: {}", finding.detail);
    RfcFinding { advisory: true, detail, ..finding.clone() }
}

/// `finding` in the form a SIP finding takes: charged to the address it
/// holds responsible (the packet's source, or the element's port for what
/// the element did with a packet it took; an element's port charges the
/// element, a system under test), the other end of its hop the
/// counterpart, no message.
fn rfc_finding(finding: &Finding) -> RfcFinding {
    let charged = finding.charged();
    let counterpart = if charged == finding.from { finding.to } else { finding.from };
    let rule = finding.rule();
    let times = match finding.count {
        1 => String::new(),
        n => format!(" (×{n})"),
    };
    let ssrc = finding.ssrc.map(|s| format!(" SSRC {:#010x}", s.get())).unwrap_or_default();
    RfcFinding {
        rule: rule.token().to_string(),
        lane: charged.to_string(),
        detail: format!(
            "{}: {}{times} at {} ms, {} → {}{ssrc} ({})",
            finding.kind.name(),
            finding.fact,
            finding.at_ms,
            finding.from,
            finding.to,
            rule.reference(),
        ),
        advisory: !finding.gates(),
        offending: None,
        charged: Some(charged.to_string()),
        counterpart: Some(counterpart.to_string()),
        at_ms: None,
    }
}

/// The panic text of a run the media rules fail: a first line naming the
/// first rule and the party it charges, then one line per finding.
pub(super) fn render_media_panic(name: &str, gating: &[(RfcFinding, Option<String>)]) -> String {
    let head = |(f, party): &(RfcFinding, Option<String>)| {
        format!("{} fired (charged to {})", f.rule, party.as_deref().unwrap_or("no party"))
    };
    let more = match gating.len() {
        0 | 1 => String::new(),
        n => format!(" (and {} more finding(s))", n - 1),
    };
    let first = gating.first().map(head).unwrap_or_default();
    let lines: Vec<String> =
        gating.iter().map(|g| format!("  • {}: {}", head(g), g.0.detail)).collect();
    format!(
        "red because media rule {first}{more}\n[{name}] the recorded media violates the media \
         rules, a hard gate of every run with a media plane (a fixture whose party deliberately \
         breaks one waives it with Harness::waive(WaiverScope::rule(..).on_party(..))):\n{}",
        lines.join("\n"),
    )
}
