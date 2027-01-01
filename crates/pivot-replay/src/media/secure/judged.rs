//! What fails a cell of a leg's SRTP: media that did not authenticate or was
//! never protected, past what a listener may miss, and a description no key
//! was taken of.

use pivot_schema::bundle::Failure;
use scenario_harness::ListenerQuality;

use super::contexts::{PLAIN, UNAUTHENTICATED};
use crate::media::director::LegRun;

/// The failures of the SRTP of `run`.
pub(in crate::media) fn failures(run: &LegRun, quality: ListenerQuality) -> Vec<Failure> {
    let Some(srtp) = &run.srtp else { return Vec::new() };
    let leg = &run.plan.leg;
    let count = |reason: &str| srtp.refused.get(reason).copied().unwrap_or(0);
    let (unauthenticated, plain) = (count(UNAUTHENTICATED), count(PLAIN));
    let fails_past_ms = u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX);
    let unheard_ms =
        unauthenticated.saturating_add(plain).saturating_mul(run.plan.ptime_ms().into());
    let not_secured = (unheard_ms > fails_past_ms).then(|| Failure::MediaNotSecured {
        leg: leg.clone(),
        unauthenticated,
        plain,
        fails_past_ms,
    });
    let refused = srtp.faults.iter().map(|fault| Failure::MediaKeyRefused {
        leg: leg.clone(),
        fault: fault.fault.clone(),
        detail: fault.detail.clone(),
    });
    refused.chain(not_secured).collect()
}
