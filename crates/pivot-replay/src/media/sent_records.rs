//! Which packets of a leg's endpoint are whose: each play's, off the trace,
//! by the socket it left from, the source it carried, and, where a stream
//! goes on in an earlier one's numbering, the packet it began with. Pure.

use std::collections::BTreeMap;

use rtp_trace::{MediaRecord, MediaTrace};

use super::director::LegRun;
use super::figures::numbered;
use super::fold::Start;

/// The RTP packets `run`'s endpoint sent for each of its starts, in the
/// starts' order: for a play, the records of its socket and of the source its packets carry
/// ([`play_sources`]), in send order; a source given to several plays is
/// the first's, but from the packet each that goes on in it began with.
/// None for any other start.
pub(crate) fn sent_records<'t>(trace: &'t MediaTrace, run: &LegRun) -> Vec<Vec<&'t MediaRecord>> {
    let mut of_start: Vec<Vec<&MediaRecord>> = run.starts.iter().map(|_| Vec::new()).collect();
    for local in run.bound_at() {
        let here: Vec<usize> = run
            .starts
            .iter()
            .enumerate()
            .filter(|(_, start)| run.leaves_from(start.index()) == local)
            .map(|(nth, _)| nth)
            .collect();
        let sent: Vec<(&MediaRecord, u32)> = trace
            .records()
            .iter()
            .filter(|r| r.from == local)
            .filter_map(|record| numbered(record).map(|n| (record, n.0)))
            .collect();
        let starts: Vec<&Start> = here.iter().filter_map(|nth| run.starts.get(*nth)).collect();
        let goes_on = |index| run.plan.plays.iter().any(|p| p.index == index && p.continues());
        let sources = play_sources(&sent, &starts, goes_on);
        let mut by_source: BTreeMap<u32, Vec<&MediaRecord>> = BTreeMap::new();
        for (record, ssrc) in &sent {
            by_source.entry(*ssrc).or_default().push(record);
        }
        let mut owner: BTreeMap<u32, usize> = BTreeMap::new();
        for ((nth, start), ssrc) in here.iter().zip(&starts).zip(sources) {
            let Some(ssrc) = ssrc else { continue };
            let took = match owner.get(&ssrc) {
                None => by_source.remove(&ssrc).unwrap_or_default(),
                Some(before) => {
                    let held = of_start.get_mut(*before);
                    held.map(|held| gone_on(held, run, start.index())).unwrap_or_default()
                }
            };
            if !took.is_empty() {
                owner.insert(ssrc, *nth);
            }
            if let Some(slot) = of_start.get_mut(*nth) {
                *slot = took;
            }
        }
    }
    of_start
}

/// The packets of `held`, an earlier play's, that stream `index` of `run`
/// sent, which goes on in its numbering: from the one it began with. None
/// where it does not go on.
fn gone_on<'t>(
    held: &mut Vec<&'t MediaRecord>,
    run: &LegRun,
    index: usize,
) -> Vec<&'t MediaRecord> {
    let goes_on = run.plan.plays.iter().any(|p| p.index == index && p.continues());
    let Some(begun) = run.begun.get(&index).filter(|_| goes_on) else { return Vec::new() };
    let began = |record: &&MediaRecord| {
        record.at_ms >= begun.at_ms && numbered(record).is_some_and(|n| n.1 == begun.seq)
    };
    held.iter().position(began).map(|at| held.split_off(at)).unwrap_or_default()
}

/// The source each of `starts`, one socket's, sent from, off the socket's
/// `sent` packets: for a play, the one its player gave it, but where that
/// is the play before's and it does not go on in it the first other source
/// sent from once it began. A play that cuts an event short restarts only
/// after the event's finals, so its player gives it the source of the play
/// before. None for any other start.
fn play_sources(
    sent: &[(&MediaRecord, u32)],
    starts: &[&Start],
    goes_on: impl Fn(usize) -> bool,
) -> Vec<Option<u32>> {
    let mut before: Option<u32> = None;
    starts
        .iter()
        .map(|start| {
            let Start::Played { index, ssrc, due_ms, waited_ms, .. } = **start else {
                return None;
            };
            let began_ms = due_ms.saturating_add(waited_ms);
            let own = match ssrc {
                Some(given) if before == Some(given) && !goes_on(index) => sent
                    .iter()
                    .find(|(record, other)| record.at_ms >= began_ms && *other != given)
                    .map(|(_, other)| *other),
                given => given,
            };
            before = own.or(before);
            own
        })
        .collect()
}
