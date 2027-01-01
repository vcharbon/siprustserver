//! What fails a cell of its legs' SRTP: one packet in clear, which is a
//! leak; media that did not authenticate or came again, which is a loss,
//! past what a listener may miss; SRTP handed to a party of RTP; and a
//! description that breaks the exchange of keys, or whose stream its party
//! refused.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;

use pivot_schema::bundle::Failure;
use rtp_trace::{MediaTrace, Seen};
use scenario_harness::ListenerQuality;

use super::contexts::{PLAIN, REPEATED, UNAUTHENTICATED};
use super::frames::Frames;
use super::{KeyFault, SrtpFigures};
use crate::media::director::LegRun;
use crate::media::sent_records::arrivals;

/// The failures of the SRTP of each of `runs`, and of what its party refused
/// against its case, beside what they `lost`. What a stranger sent in clear,
/// whichever way it came, is not the system's media.
pub(in crate::media) fn failures(
    trace: &MediaTrace,
    runs: &[LegRun],
    lost: &[Failure],
    quality: ListenerQuality,
) -> Vec<Failure> {
    let strangers: HashSet<Seen> =
        runs.iter().flat_map(|run| run.said_by_strangers(trace)).collect();
    let is_mixed = runs.iter().any(|run| run.srtp.is_some());
    let of = |run: &LegRun| {
        let unsecured = match &run.srtp {
            Some(srtp) => {
                let duplicated = duplicated_by_others(trace, runs, run);
                not_secured(run, srtp, (&strangers, duplicated), quality)
            }
            None if is_mixed => still_secured(trace, runs, run, lost, quality),
            None => None,
        };
        refused(run).into_iter().chain(unsecured).collect::<Vec<_>>()
    };
    runs.iter().flat_map(of).collect()
}

fn refused(run: &LegRun) -> Vec<Failure> {
    let faults = run.srtp.as_ref().map(|srtp| srtp.faults.as_slice()).unwrap_or_default();
    key_refused(&run.plan.leg, faults, &run.declined)
}

/// The `faults` of the system's descriptions to the party of `leg`, and where
/// there is none why it `declined` a stream.
pub(in crate::media) fn key_refused(
    leg: &str,
    faults: &[KeyFault],
    declined: &[KeyFault],
) -> Vec<Failure> {
    let said = if faults.is_empty() { declined } else { faults };
    let failure = |KeyFault { fault, detail }: &KeyFault| Failure::MediaKeyRefused {
        leg: leg.to_string(),
        fault: fault.clone(),
        detail: detail.clone(),
    };
    said.iter().map(failure).collect()
}

/// What `run`'s party took and could not hear, where that fails: of the
/// packets in clear none of `strangers`, of those that came again none of the
/// `duplicated` ones.
fn not_secured(
    run: &LegRun,
    srtp: &SrtpFigures,
    (strangers, duplicated): (&HashSet<Seen>, u64),
    quality: ListenerQuality,
) -> Option<Failure> {
    let of = |counts: &BTreeMap<String, u64>, why| counts.get(why).copied().unwrap_or(0);
    let plain = count(srtp.plain.iter().filter(|seen| !strangers.contains(seen)));
    let plain_rtcp = of(&srtp.refused_rtcp, PLAIN);
    let unauthenticated = of(&srtp.refused, UNAUTHENTICATED);
    let repeated = of(&srtp.refused, REPEATED).saturating_sub(duplicated);
    let is_leak = plain.saturating_add(plain_rtcp) > 0;
    let unheard = unauthenticated.saturating_add(repeated);
    (is_leak || is_missed(run, unheard, quality)).then(|| Failure::MediaNotSecured {
        leg: run.plan.leg.clone(),
        plain,
        plain_rtcp,
        unauthenticated,
        repeated,
        fails_past_ms: fails_past_ms(quality),
    })
}

/// The packets that reached `run`'s party of RTP still protected, where a
/// listener misses them or a stream to it is `lost` besides.
fn still_secured(
    trace: &MediaTrace,
    runs: &[LegRun],
    run: &LegRun,
    lost: &[Failure],
    quality: ListenerQuality,
) -> Option<Failure> {
    let leg = &run.plan.leg;
    let own: HashSet<SocketAddr> = run.public().into_iter().map(|(at, _)| at).collect();
    let to_it = arrivals(trace, runs).filter(|record| own.contains(&record.to));
    let packets = count(to_it.filter(|record| looks_protected(runs, run, &record.seen)));
    let loses = |failure: &Failure| matches!(failure, Failure::MediaLost { to_leg, .. } if to_leg.as_ref() == Some(leg));
    let fails = is_missed(run, packets, quality) || (packets > 0 && lost.iter().any(loses));
    fails.then(|| Failure::MediaStillSecured { leg: leg.clone(), packets })
}

/// Whether `seen`, which reached `run`'s party, is audio and the tag of a
/// suite: of a length no player of `runs` gives a packet in clear.
fn looks_protected(runs: &[LegRun], run: &LegRun, seen: &Seen) -> bool {
    let Some(rtp) = seen.rtp() else { return false };
    let (pt, len) = (rtp.payload_type.get(), usize::from(rtp.payload_len));
    let frames = |run: &LegRun| Frames::of(run.plan.ptime_ms());
    let is_clear = runs.iter().map(frames).any(|frames| frames.are_clear(pt, len));
    !is_clear && frames(run).are_protected(pt, len)
}

/// How many RTP packets the other parties of `runs` than `of`'s sent again:
/// their paths duplicate them on purpose.
fn duplicated_by_others(trace: &MediaTrace, runs: &[LegRun], of: &LegRun) -> u64 {
    let others = runs.iter().filter(|run| run.plan.leg != of.plan.leg);
    let from: HashSet<SocketAddr> = others.flat_map(LegRun::public).map(|(at, _)| at).collect();
    let mut sent = HashSet::new();
    let sent_by_them = trace.records().iter().filter(|record| from.contains(&record.from));
    let rtp = sent_by_them.filter(|record| record.seen.rtp().is_some());
    count(rtp.filter(|record| !sent.insert((record.from, record.to, record.seen))))
}

/// Whether `packets` of `run`'s are more than a listener may miss.
fn is_missed(run: &LegRun, packets: u64, quality: ListenerQuality) -> bool {
    packets.saturating_mul(run.plan.ptime_ms().into()) > fails_past_ms(quality)
}

fn fails_past_ms(quality: ListenerQuality) -> u64 {
    u64::try_from(quality.fails_past.as_millis()).unwrap_or(u64::MAX)
}

fn count<T>(of: impl Iterator<Item = T>) -> u64 {
    u64::try_from(of.count()).unwrap_or(u64::MAX)
}
