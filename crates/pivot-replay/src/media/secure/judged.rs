//! What fails a cell of a leg's SRTP: media that did not authenticate or was
//! never protected, past what a listener may miss, and a description its
//! party took no key or no stream of.

use std::collections::HashSet;

use pivot_schema::bundle::Failure;
use rtp_trace::{MediaTrace, Seen};
use scenario_harness::ListenerQuality;

use super::contexts::UNAUTHENTICATED;
use super::KeyFault;
use crate::media::director::LegRun;

/// The failures of the SRTP of each of `runs`, and of what its party refused
/// against its case. What a stranger sent in clear, whichever way it came, is
/// not the system's media.
pub(in crate::media) fn failures(
    trace: &MediaTrace,
    runs: &[LegRun],
    quality: ListenerQuality,
) -> Vec<Failure> {
    let strangers: HashSet<Seen> =
        runs.iter().flat_map(|run| run.said_by_strangers(trace)).collect();
    runs.iter().flat_map(|run| failures_of(run, &strangers, quality)).collect()
}

fn failures_of(run: &LegRun, strangers: &HashSet<Seen>, quality: ListenerQuality) -> Vec<Failure> {
    let leg = &run.plan.leg;
    let refused = |fault: &KeyFault| Failure::MediaKeyRefused {
        leg: leg.clone(),
        fault: fault.fault.clone(),
        detail: fault.detail.clone(),
    };
    let Some(srtp) = &run.srtp else { return run.declined.iter().map(refused).collect() };
    let unauthenticated = srtp.refused.get(UNAUTHENTICATED).copied().unwrap_or(0);
    let unsecured = srtp.plain.iter().filter(|seen| !strangers.contains(seen)).count();
    let plain = u64::try_from(unsecured).unwrap_or(u64::MAX);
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
