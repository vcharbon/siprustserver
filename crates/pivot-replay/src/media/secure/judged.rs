//! What fails a cell of a leg's SRTP: media that did not authenticate or was
//! never protected, past what a listener may miss, and a description its
//! party took no key or no stream of.

use pivot_schema::bundle::Failure;
use scenario_harness::ListenerQuality;

use super::contexts::{PLAIN, UNAUTHENTICATED};
use super::KeyFault;
use crate::media::director::LegRun;

/// The failures of the SRTP of `run`, and of what its party refused against its
/// case.
pub(in crate::media) fn failures(run: &LegRun, quality: ListenerQuality) -> Vec<Failure> {
    let leg = &run.plan.leg;
    let refused = |fault: &KeyFault| Failure::MediaKeyRefused {
        leg: leg.clone(),
        fault: fault.fault.clone(),
        detail: fault.detail.clone(),
    };
    let Some(srtp) = &run.srtp else { return run.declined.iter().map(refused).collect() };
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
    let faults = if srtp.faults.is_empty() { &run.declined } else { &srtp.faults };
    faults.iter().map(refused).chain(not_secured).collect()
}
