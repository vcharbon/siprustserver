//! Which packets of a leg's endpoint are whose: each play's, off the trace,
//! by the socket it left from, the source it carried, and, where a stream
//! goes on in an earlier one's numbering, the packet it began with. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, MediaTrace};

use super::director::LegRun;
use super::figures::numbered;
use super::fold::Start;

/// The RTP packets `run`'s endpoint sent for each of its starts, in the
/// starts' order: for a play, the records of its socket and of the source its packets carry
/// ([`play_sources`]), in the order sent; a source given to several plays is
/// the first's, but for what each that goes on in it sent ([`owner_of`]).
/// None for any other start.
pub(crate) fn sent_records<'t>(trace: &'t MediaTrace, run: &LegRun) -> Vec<Vec<&'t MediaRecord>> {
    let mut of_start: Vec<Vec<&MediaRecord>> = run.starts.iter().map(|_| Vec::new()).collect();
    for place in run.places() {
        let addresses: BTreeSet<SocketAddr> = place.addresses().collect();
        let here: Vec<usize> = run
            .starts
            .iter()
            .enumerate()
            .filter(|(_, start)| run.socket_of(start.index()) == place.name)
            .map(|(nth, _)| nth)
            .collect();
        let sent: Vec<(&MediaRecord, u32)> = trace
            .records()
            .iter()
            .filter(|r| addresses.contains(&r.from))
            .filter_map(|record| numbered(record).map(|n| (record, n.0)))
            .collect();
        let starts: Vec<&Start> = here.iter().filter_map(|nth| run.starts.get(*nth)).collect();
        let goes_on = |index| run.plan.plays.iter().any(|p| p.index == index && p.continues());
        let sources = play_sources(&sent, &starts, goes_on);
        let mut by_source: BTreeMap<u32, Vec<&MediaRecord>> = BTreeMap::new();
        for (record, ssrc) in &sent {
            by_source.entry(*ssrc).or_default().push(record);
        }
        let mut playing: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for ((nth, start), ssrc) in here.iter().zip(&starts).zip(sources) {
            let Some(ssrc) = ssrc else { continue };
            let plays = playing.entry(ssrc).or_default();
            if plays.is_empty() || goes_on(start.index()) {
                plays.push(*nth);
            }
        }
        for (ssrc, plays) in playing {
            for record in by_source.remove(&ssrc).unwrap_or_default() {
                let owner = owner_of(record, &plays, run);
                if let Some(slot) = owner.and_then(|nth| of_start.get_mut(nth)) {
                    slot.push(record);
                }
            }
        }
    }
    of_start.into_iter().map(in_sequence).collect()
}

/// `sent`, one play's packets, in the order their sequence numbers count
/// (RFC 3550 §A.1) and each once: a path may have sent one twice, or let one
/// overtake another.
fn in_sequence(sent: Vec<&MediaRecord>) -> Vec<&MediaRecord> {
    let mut by_place: BTreeMap<i64, &MediaRecord> = BTreeMap::new();
    let mut latest: Option<(i64, u16)> = None;
    for record in sent {
        let Some(rtp) = record.seen.rtp() else { continue };
        let place = latest.map_or(0, |(place, seq)| {
            let ahead = rtp.seq.get().wrapping_sub(seq).cast_signed();
            place.saturating_add(i64::from(ahead))
        });
        latest = latest.max(Some((place, rtp.seq.get())));
        by_place.entry(place).or_insert(record);
    }
    by_place.into_values().collect()
}

/// Which of `plays`, the starts of `run` that share `record`'s numbering one
/// after another, sent it: of those it counts on from, the one that had it
/// due nearest the instant it left, the latest of two as near. A path may
/// have lost the packet a play began with, or let its packets overtake one
/// another.
fn owner_of(record: &MediaRecord, plays: &[usize], run: &LegRun) -> Option<usize> {
    let first = plays.first().copied();
    let Some((_, seq, _)) = numbered(record).filter(|_| plays.len() > 1) else { return first };
    let off_ms = |nth: &usize| {
        let index = run.starts.get(*nth)?.index();
        let begun = run.begun.get(&index)?;
        let ptime_ms = run.plan.plays.iter().find(|p| p.index == index)?.ptime_ms;
        let after = u64::try_from(seq.wrapping_sub(begun.seq).cast_signed()).ok()?;
        let due_ms = begun.at_ms.saturating_add(after.saturating_mul(u64::from(ptime_ms)));
        Some((record.at_ms.abs_diff(due_ms), *nth))
    };
    let nearest = plays.iter().rev().filter_map(off_ms).min_by_key(|(off_ms, _)| *off_ms);
    nearest.map(|(_, nth)| nth).or(first)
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
