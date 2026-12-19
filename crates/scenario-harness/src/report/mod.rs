//! Report renderers — the text, HTML and sequence-diagram views of a run.
//! Every renderer consumes the **recording**:
//! the `RecordedSipEntry` trace projected by `sip_net_testkit::to_sip_entries` plus the
//! `RecordedScenario` (lanes + anomalies) drained from the `layer-harness`
//! `Recorder`. Nothing here reads interpreter state — the record is the source
//! of truth (the recording-first design of ADR-0006).

pub mod html;
pub mod http;
pub mod http_verdict;
pub mod media;
pub mod project;
pub mod text;
pub mod wire;

use std::path::{Path, PathBuf};

use crate::run::RunReport;

/// Project a finished run into the neutral [`seq_report::SeqDoc`] — the SIP
/// rows, the HTTP exchanges, the RTP streams, the RFC cross-message anomaly
/// fold and the report's extra anomalies — for callers that persist it (the
/// E2E `result.json`, ADR-0018, whose `rfc` field keeps the rule-sourced
/// findings only) and draw it later via `seq_report::render_svg`/`render_html`.
/// Failed expects stay out.
pub fn seq_doc(report: &RunReport) -> seq_report::SeqDoc {
    let mut anomalies = cross_message_anomalies(report);
    anomalies.extend(report.extra_anomalies.iter().cloned());
    let entries = report.entries();
    let http = report.http_entries();
    let scenario = report.scenario();
    planes_doc(report, &entries, &http, &scenario, &anomalies)
}

/// The doc of every plane of `report`: its SIP `entries` with `anomalies`,
/// its `http` exchanges, and its RTP streams read with the run's
/// [`RunReport::stream_options`].
fn planes_doc(
    report: &RunReport,
    entries: &[sip_net_testkit::RecordedSipEntry],
    http: &[http_net_testkit::RecordedHttpEntry],
    scenario: &layer_harness::RecordedScenario,
    anomalies: &[seq_report::Anomaly],
) -> seq_report::SeqDoc {
    let doc = project::sip_doc(
        &report.scenario_name,
        report.description.as_deref(),
        entries,
        scenario,
        report.passed(),
        anomalies,
    );
    let doc = http::with_rows(doc, http, &scenario.lanes);
    let streams = report.streams(&report.stream_options());
    media::with_streams(doc, &streams, &scenario.lanes)
}

/// The extra (non-recorder) anomalies the WRITTEN artifacts carry: the RFC
/// cross-message fold, the report's extra anomalies, plus every FAILED
/// `ExpectOutcome` rendered as a gating
/// anomaly — so the artifacts state WHY a run is `FAIL` (the Drop-path writer
/// pushes the panic message as a failed expect; a data-DSL mismatch lists what
/// was expected vs received). Passing outcomes add nothing. [`write_all`]-only:
/// [`seq_doc`] keeps the pure RFC fold, because its consumers (the E2E
/// `result.json` `rfc` field) publish the doc anomalies AS RFC findings.
fn doc_anomalies(report: &RunReport) -> Vec<seq_report::Anomaly> {
    let mut anomalies = cross_message_anomalies(report);
    anomalies.extend(report.media_findings().iter().map(media_anomaly));
    anomalies.extend(report.extra_anomalies.iter().cloned());
    anomalies.extend(report.expects.iter().filter(|e| !e.passed).map(|e| {
        seq_report::Anomaly {
            check: "expect".to_string(),
            detail: format!("[{}] expected {}: {}", e.agent, e.expected, e.detail),
            lane: None,
            endpoint: None, // the `[{agent}]` prefix in `detail` carries attribution
            advisory: Some(false),
            row_seqs: Vec::new(),
            rule_sourced: false, // a step's expect, not an audit rule
        }
    }));
    anomalies
}

/// A media rule's finding as a doc anomaly, beside the SIP rules' own: its
/// token, its fact, the source it charges, its level.
fn media_anomaly(finding: &rtp_rules::Finding) -> seq_report::Anomaly {
    let rule = finding.rule();
    seq_report::Anomaly {
        check: rule.token().to_string(),
        detail: format!(
            "{}: {} (×{}) at {} ms, {} → {} ({})",
            finding.kind.name(),
            finding.fact,
            finding.count,
            finding.at_ms,
            finding.from,
            finding.to,
            rule.reference()
        ),
        lane: Some(finding.from.to_string()),
        endpoint: None,
        advisory: Some(!finding.gates()),
        row_seqs: Vec::new(),
        rule_sourced: true,
    }
}

/// RFC status reaches the report: fold the report's full-suite finding set
/// ([`RunReport::rfc_findings`] — the SHARED role-aware evaluator
/// `sip_net_testkit::evaluate_rfc_findings`, run once per report) into the doc
/// anomalies, each tagged with its rule name and its advisory/gating severity.
/// The evaluator applies **subject dispatch** — a finding is kept only when
/// the rule's `subject()` intersects the originating bind's declared roles —
/// so the report can no longer list a proxy-subject rule against a UA lane
/// (the e2e false-positive class). This is the same pass the `agent.rs` hard
/// gate panics on; the two can never disagree: an advisory rule that gates the
/// stack under test reads as gating on a finding charged to a lane bound as
/// SUT, and a finding on a hop between two such lanes of a rule informative
/// inside the SUT reads as advisory.
///
/// (For the `agent.rs` path the recorder also carries these rules natively, so
/// findings duplicate the recorder's ledger entries — the projector dedupes
/// them; for the `run.rs` path, whose recorder carries no rules, this fold is
/// the only source.)
fn cross_message_anomalies(report: &RunReport) -> Vec<seq_report::Anomaly> {
    // A finding's `offending` is a 1-based index into the AUDIT wire view;
    // resolve it to that entry's global `seq` — the stable row identity the
    // rendered doc keys on (the doc's rows are a superset view over the same
    // recording, so seq equality is the join).
    let wire = sip_net_testkit::audit_wire_entries(report.events());
    let sut: Vec<std::net::SocketAddr> = report
        .scenario()
        .lanes
        .iter()
        .filter(|l| l.network == layer_harness::NetworkTag::Core)
        .map(|l| l.addr)
        .collect();
    let is_sut =
        |bind: &str| sip_net_testkit::report::lane_addr(bind).is_some_and(|at| sut.contains(&at));
    let gates = |f: &sip_net_testkit::RfcFinding| {
        sip_net_testkit::rfc_rule_gates_sut(&f.rule) && f.charged.as_deref().is_some_and(is_sut)
    };
    report
        .rfc_findings()
        .iter()
        .map(|f| seq_report::Anomaly {
            check: f.rule.clone(),
            detail: f.detail.clone(),
            lane: Some(f.lane.clone()),
            endpoint: None, // resolved against the recorder lanes by `sip_doc`
            advisory: Some((f.advisory && !gates(f)) || f.inside_sut(is_sut)),
            row_seqs: f
                .offending
                .and_then(|i| wire.get(i - 1))
                .map(|e| vec![e.seq])
                .unwrap_or_default(),
            rule_sourced: true, // straight off the audit registry
        })
        .collect()
}

/// Render and write the artifacts of a run under `out_dir`: `<name>.svg` and
/// `<name>.html` (one doc, the SIP, HTTP and media planes),
/// `<name>.global.txt` (the same doc), `<net>/<agent>.txt` per endpoint and
/// `service/<name>.txt` per recorded HTTP service. Returns the paths written.
pub fn write_all(report: &RunReport, out_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = report.entries();
    let http = report.http_entries();
    let scenario = report.scenario();
    let name = &report.scenario_name;

    let extra_anomalies = doc_anomalies(report);

    std::fs::create_dir_all(out_dir)?;
    let mut written = Vec::new();

    let doc = planes_doc(report, &entries, &http, &scenario, &extra_anomalies);

    let svg_path = out_dir.join(format!("{name}.svg"));
    std::fs::write(&svg_path, seq_report::render_svg(&doc))?;
    written.push(svg_path);

    let html_path = out_dir.join(format!("{name}.html"));
    std::fs::write(&html_path, seq_report::render_html(&doc))?;
    written.push(html_path);

    let texts = text::render(&doc, &entries, &http, &scenario, report.passed());
    written.extend(texts.write_to(out_dir)?);

    Ok(written)
}
