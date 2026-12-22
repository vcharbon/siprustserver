//! What the end of a run holds when its harness drops: the report it writes,
//! then its gates (model invariants, the replication codec, the R3 teardown,
//! the RFC audit, the media rules, the tier gate), each failing a test that is
//! not already failing.

use super::FailoverHarness;

impl Drop for FailoverHarness {
    /// The run's end, in order:
    ///
    /// 1. **The report, when still armed**: a run that wrote none drops the
    ///    unified `report.{html,global.txt,replication.mmd}` under
    ///    `target/seq-reports/<name>/`, a failing one included, its RFC findings
    ///    listed. Errors are swallowed and a render panic caught, so the drop
    ///    never double-panics.
    /// 2. **The model gate**: a turn of any worker that broke a model invariant
    ///    fails the test.
    /// 3. **The replication codec**: a frame the codec refused at any reader of
    ///    the fabric fails the test.
    /// 4. **The R3 teardown**: a run whose workers ran and that never called
    ///    [`FailoverHarness::tear_down`] fails.
    /// 5. **The trace gates**, unless the harness was consumed or the test is
    ///    already failing: a request a simulated UA's dialog table refused, an
    ///    RFC 3261 audit finding (the audit the teardown took as the calls
    ///    ended, else one taken now), a media rule's finding, and a
    ///    window-table row that fired where the run's measured tier keeps it
    ///    closed, each fail the test.
    fn drop(&mut self) {
        if self.report_on_drop.get() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.write_report_on_drop()
            }));
        }
        b2bua_harness::model_gate::gate_on_drop(self.since);
        if !std::thread::panicking() {
            self.repl_sim.assert_every_frame_decoded();
        }
        if !std::thread::panicking() && self.harness.remains.owed() {
            panic!(
                "[{}] the run ended without its R3 teardown: end its calls, then \
                 `FailoverHarness::tear_down`",
                self.name,
            );
        }
        if self.harness.inner.lock().map(|g| g.is_none()).unwrap_or(true) {
            return;
        }
        if std::thread::panicking() {
            return;
        }
        let dialog = self.harness.inner.lock().ok().and_then(|g| g.as_ref()?.dialog_gate_failure());
        if let Some(why) = dialog {
            panic!("{why}");
        }
        let findings =
            self.harness.remains.take_audit().unwrap_or_else(|| self.rfc_audit_findings());
        if !findings.is_empty() {
            panic!(
                "[{}] SIP RFC 3261 audit violation(s) on the recorded trace — a real \
                 UA would have rejected these, so this test MUST fail (RFC check is a \
                 mandatory hard gate):\n{}",
                self.name,
                findings
                    .iter()
                    .map(|(lane, detail)| format!("  • [{lane}] {detail}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
        if let Some(why) = self.media_gate_failure().or_else(|| self.tier_gate_failure()) {
            panic!("{why}");
        }
    }
}
