//! Per-CAMPAIGN structural-waiver aggregation (ADR-0024 §6). A load campaign
//! samples a subset of its calls; the unused-waiver gate must aggregate a
//! waiver's "did it ever filter a finding" ACROSS those sampled calls, never
//! per call — a single call legitimately exercises only its own branch, so a
//! per-call gate would fire on every waiver that call did not happen to need.
//! A scenario's calls may each carry a waiver list of their own (a drawn
//! non-compliance waives its party on that call alone): each waiver is
//! tallied by its scope, wherever it sits in a call's list.
//!
//! A `.conditional()` scope (every capture-derived waiver, and a case's lowered
//! `allowViolations`) is NEVER reported: a divergent branch may legitimately
//! never trip the waived rule. Only a hand-written non-conditional waiver that
//! filtered nothing all campaign long surfaces — the meaningful "this waiver is
//! stale" signal.

use scenario_harness::WaiverScope;

/// One scenario's waivers, as its calls stated them, plus their campaign-wide
/// "was used" tally.
#[derive(Default)]
pub struct CampaignWaivers {
    scopes: Vec<WaiverScope>,
    /// OR-aggregated across every sampled call's used flag for that scope.
    used: Vec<bool>,
}

impl CampaignWaivers {
    /// OR-fold one sampled call's waivers `scopes` and its per-waiver used
    /// `mask`, aligned to them; a scope first seen joins the tally unused.
    pub fn record(&mut self, scopes: &[WaiverScope], mask: &[bool]) {
        debug_assert_eq!(scopes.len(), mask.len(), "a used mask aligns to its waivers");
        for (scope, &m) in scopes.iter().zip(mask) {
            let at = match self.scopes.iter().position(|s| s == scope) {
                Some(at) => at,
                None => {
                    self.scopes.push(scope.clone());
                    self.used.push(false);
                    self.scopes.len() - 1
                }
            };
            self.used[at] |= m;
        }
    }

    /// The non-conditional waivers that filtered NOTHING across the whole
    /// campaign — the surfaced "stale waiver" set.
    pub fn unused(&self) -> Vec<&WaiverScope> {
        self.scopes
            .iter()
            .zip(&self.used)
            .filter(|(s, &u)| !u && !s.is_conditional())
            .map(|(s, _)| s)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-0024 §6: per-campaign aggregation — an unused NON-conditional waiver
    /// surfaces; a `.conditional()` one stays silent; a waiver used by SOME
    /// sampled call (not all) does not surface, wherever it sits in that
    /// call's list.
    #[test]
    #[ignore = "slow lane: loadgen"]
    fn per_campaign_unused_aggregation() {
        let a = WaiverScope::rule("rfc3261.a", "stale hand-written").on_party("alice");
        let b = WaiverScope::rule("rfc3261.b", "conditional capture waiver").conditional();
        let c = WaiverScope::rule("rfc3261.c", "used somewhere").on_party("bob");
        let mut t = CampaignWaivers::default();
        t.record(&[a.clone(), b.clone(), c.clone()], &[false, false, false]);
        t.record(&[c.clone(), a.clone()], &[true, false]);
        t.record(&[a, b, c], &[false, false, false]);

        let unused: Vec<&str> = t.unused().iter().map(|w| w.rule_id()).collect();
        assert_eq!(unused, vec!["rfc3261.a"], "only the stale non-conditional waiver surfaces");
    }

    #[test]
    #[ignore = "slow lane: loadgen"]
    fn empty_campaign_reports_nothing() {
        let c = CampaignWaivers::default();
        assert!(c.unused().is_empty());
    }
}
