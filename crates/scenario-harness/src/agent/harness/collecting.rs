//! The collecting finish: [`Harness::finish_collecting`], the run's end that
//! returns its gating findings with the report instead of panicking on them.

use super::super::dialog_gate::{as_findings, surviving_verdicts};
use super::super::rule_coverage;
use super::super::run_guards::{rfc_hard_gate_findings, waived_sut_line};
use super::{waived_findings, Harness};
use crate::run::RunReport;

impl Harness {
    /// [`finish`](Self::finish) that **collects** the hard-gate findings
    /// instead of panicking — for executors (the e2e run core) that want a
    /// gating RFC violation to FAIL the cell *with the full report intact*
    /// (diagram, checks, findings table) rather than crash it report-less.
    /// The returned findings are exactly the set `finish` would have panicked
    /// on: non-advisory, subject-applicable to the originating bind's declared
    /// roles, and not waived via a scoped waiver / [`allow_violation`](Self::allow_violation),
    /// then one per flow the media measure fails that no waiver covers,
    /// then one per player that refused sends it did not declare
    /// ([`declare_refused`](Self::declare_refused)), then one per listener
    /// judgement that fails the run
    /// ([`AgentMedia::hears`](crate::AgentMedia::hears)), and last, advisory,
    /// one per listener that heard its speaker degraded
    /// ([`ListenerQuality`](crate::ListenerQuality)). The report's RFC
    /// findings list the refused sends returned and every listener's figure,
    /// so a reader of the report alone gates on the same list.
    ///
    /// The unused-waiver check is [`finish`](Self::finish)-only: this collecting
    /// path applies the waivers but does NOT error on one that filtered nothing
    /// (an executor keeps the report over a dead-waiver abort).
    pub async fn finish_collecting(self) -> (RunReport, Vec<sip_net_testkit::RfcFinding>) {
        self.dump.disarm();
        self.artifact_dump.disarm();
        self.cseq_gate.disarm();
        self.voices().quiet();
        self.run_finish_settles().await;
        self.settle_network().await;
        self.judge_unread();
        let events = self.recording.channel().snapshot();
        let audit = sip_net_testkit::evaluate_rfc_audit(&events);
        let rfc_findings = audit.findings;
        let (gate, verdicts, media) = {
            let waivers = self.waivers.borrow();
            let mut gate = rfc_hard_gate_findings(&rfc_findings, &events, &waivers, &self.recorder);
            rule_coverage::record(&self.name, &audit.population, waived_findings(&gate));
            let (verdicts, waived_dialog) = surviving_verdicts(&self.judges.borrow(), &waivers);
            let media = self.media_gate(&events, &waivers);
            gate.waived_sut.extend(waived_dialog);
            gate.waived_sut.extend(media.iter().flat_map(|m| m.waived_sut.clone()));
            (gate, verdicts, media)
        };
        if let Some(line) = waived_sut_line(&gate.waived_sut) {
            eprintln!("[{}] {line}", self.name);
        }
        let mut gating = as_findings(verdicts);
        gating.extend(gate.gating.into_iter().map(|g| g.finding));
        let mut measured = Vec::new();
        let media = media.map(|m| {
            gating.extend(m.gating.into_iter().map(|(finding, _)| finding));
            gating.extend(m.measure_failing.into_iter().map(|(finding, _)| finding));
            measured = m.measured;
            (m.trace, m.findings, m.forwarding)
        });
        let refused = self.voices().refused_findings();
        gating.extend(refused.iter().cloned());
        let (collected, listened) = {
            let waivers = self.waivers.borrow();
            (self.voices().collected_findings(&waivers), self.voices().listener_findings(&waivers))
        };
        gating.extend(collected);
        let audit = self.recording.close().await;
        let anchors = self.anchors.borrow().clone();
        let description = self.description.borrow().clone();
        let mut report = RunReport::from_recording(
            self.name,
            description,
            self.recorder,
            events,
            audit,
            anchors,
        )
        .reading_streams_with(self.stream_options.get());
        report.seed_rfc_findings([rfc_findings, refused, measured, listened].concat());
        report.seed_waived_sut_findings(gate.waived_sut);
        if let Some((trace, findings, forwarding)) = media {
            report.seed_media(trace, findings, forwarding);
        }
        (report, gating)
    }
}
