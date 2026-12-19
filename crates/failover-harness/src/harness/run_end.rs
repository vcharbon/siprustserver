//! What the end of a run holds when its harness drops: the report it writes,
//! then its gates (model invariants, the R3 teardown, the RFC audit, the
//! tier gate), each failing a test that is not already failing.

use super::FailoverHarness;

impl Drop for FailoverHarness {
    /// **Write-on-Drop report fallback** (when still armed): a test that never
    /// called an explicit report path still drops the unified
    /// `report.{html,global.txt,replication.mmd}` (the callflow — including on
    /// panic/failure) under `target/seq-reports/<name>/`. Disarmed paths skip.
    /// Infallible + panic-free: errors are swallowed and a render panic is caught
    /// under `catch_unwind` so Drop never double-panics.
    ///
    /// RFC 3261 audit enforcement is a MANDATORY HARD GATE here: after the
    /// best-effort artifact write (so a failing test still drops its callflow under
    /// `target/seq-reports/<name>/`), the recorded trace's RFC CSeq findings are
    /// computed and — if any exist and the test is not already unwinding — Drop
    /// `panic!`s, failing the test. This is automatic (no per-test opt-in), so
    /// EVERY FailoverHarness-based test whose trace violates the in-dialog CSeq
    /// rule fails. The `!std::thread::panicking()` guard prevents a double-panic
    /// when the test is already failing (e.g. an explicit `assert_sip_rfc_clean`
    /// fired first, or any other assertion). Skips entirely if the inner harness
    /// was consumed (nothing to read).
    fn drop(&mut self) {
        // Best-effort artifact write FIRST, so even a failing cell leaves its
        // callflow under target/seq-reports/<name>/. Disarmed paths skip. The
        // write itself sets passed=false + lists the RFC findings when the trace
        // violates the rule (see write_report_on_drop / unified_doc).
        if self.report_on_drop.get() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.write_report_on_drop()
            }));
        }

        // A turn of any worker that broke a model invariant fails the test.
        b2bua_harness::model_gate::gate_on_drop(self.since);

        // A run whose workers ran ends with its R3 teardown.
        if !std::thread::panicking() && self.harness.remains.owed() {
            panic!(
                "[{}] the run ended without its R3 teardown: end its calls, then \
                 `FailoverHarness::tear_down`",
                self.name,
            );
        }

        // If the harness was consumed there is nothing to audit — skip (mirrors
        // the write-on-Drop guard).
        if self.harness.inner.lock().map(|g| g.is_none()).unwrap_or(true) {
            return;
        }

        // Hard gate: a CSeq violation on the recorded trace MUST fail the test.
        // Never double-panic while already unwinding.
        if std::thread::panicking() {
            return;
        }
        // A request a simulated UA's dialog table refused fails the test too.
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
        // A row of the window table that fired where the run's measured tier
        // keeps it closed fails the test as any finding does.
        if let Some(why) = self.tier_gate_failure() {
            panic!("{why}");
        }
    }
}
