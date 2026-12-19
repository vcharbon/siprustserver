//! What the parties of a cell observed, and its comparison with the uncut run
//! of the same shape: a Guaranteed cell's parties see what they would have
//! seen with no loss (ADR-0055 §11), and so do those of an incident that
//! loses no worker ([`Incident::loses_no_worker`]), in every tier. A call
//! that lost a worker may see beyond the uncut run the closed list of what
//! losing one worker adds; a call that lost none sees none of it:
//!
//! - one more 100 Trying per change of serving node;
//! - an unreliable provisional the cut run never delivered, a 100 included;
//! - an answer drawn by the sender's retransmission rather than its first
//!   send: a response or an ACK delivered later;
//! - a request whose answer died with the worker sent again, once, before
//!   its call's BYE unless it is that BYE; a third copy differs;
//! - a request crossing its call's BYE answered 481 on its retransmission,
//!   the record of its answer lost with the worker, once per request; and,
//!   where the dead worker's last write, the BYE's turn, never reached the
//!   survivor, that request relayed once to the BYE's sender, who answers it
//!   481 (RFC 5407 §3.2.2), the hop ACK of an INVITE's 481 with it;
//! - the B2BUA's keepalive OPTIONS of a dialog shifted by a change of serving
//!   node ([`keepalive_shift`](crate::keepalive_shift));
//! - a CANCEL crossing the answer (RFC 3261 §9.1), widened by the detection
//!   time of an unannounced kill, seen from either side: the callee is
//!   answered and released, the caller answered and hanging up at once or
//!   keeping its 487, the call's one CDR saying so ([`cancel_race`]);
//! - two CDRs of one incarnation, or none when the dead worker had not
//!   published it.
//!
//! A cell where a service deadline expired between an unannounced kill and
//! the takeover is not compared at all (the sweep's `service_deadline`).
//!
//! A party's transcript is every datagram delivered to it
//! ([`observed`]), read as [`transcript`] does.

mod align;
mod cancel_race;
mod observed;
mod transcript;

use std::collections::BTreeMap;

use observed::Disposition;
pub use observed::Observed;
use transcript::Transcript;

use crate::incident::Incident;
use crate::keepalive_shift::Shift;

/// The changes of serving node `incident` makes in a call it leaves
/// Guaranteed: the backup serves after a killed primary, and a rebooted one
/// takes the call back; a killed backup changes none, nor do proxies that
/// disagree on a live primary, whose backup relays to it what it is routed.
pub fn serving_changes(incident: Incident) -> usize {
    match incident {
        Incident::PrimaryKilled | Incident::PrimaryKilledUnannounced => 1,
        Incident::PrimaryRebooted => 2,
        _ => 0,
    }
}

/// How `incident` moves a call it leaves Guaranteed between serving nodes,
/// as the keepalive reads it.
pub fn keepalive_shift(incident: Incident) -> Shift {
    match incident {
        Incident::PrimaryKilled | Incident::PrimaryKilledUnannounced => Shift::TakenOver,
        Incident::PrimaryRebooted => Shift::Reclaimed,
        _ => Shift::Unmoved,
    }
}

/// How `cut`, struck by `incident`, departs from `uncut` beyond what losing
/// one worker may add; one line per difference, empty when none. `end_lost`:
/// the dead primary's last write never reached the survivor.
pub fn differences(
    uncut: &Observed,
    cut: &Observed,
    incident: Incident,
    end_lost: bool,
) -> Vec<String> {
    let expected = transcripts(uncut);
    let allowed = Allowed {
        trying: serving_changes(incident),
        lost: incident.kills_the_primary(),
        end_lost,
        shift: keepalive_shift(incident),
    };
    let found = compare(&expected, &uncut.cdrs, cut, allowed);
    if found.is_empty() || incident != Incident::PrimaryKilledUnannounced {
        return found;
    }
    let crossed = cancel_race::crossed(&expected, &uncut.cdrs);
    if crossed.iter().any(|(parties, cdrs)| compare(parties, cdrs, cut, allowed).is_empty()) {
        return Vec::new();
    }
    found
}

/// How `cut`, a call neither of whose owners an incident struck, departs
/// from `uncut`: such a call sees nothing of the incident, nothing of what
/// losing a worker adds (R4).
pub fn differences_of_a_bystander(uncut: &Observed, cut: &Observed) -> Vec<String> {
    let allowed = Allowed { trying: 0, lost: false, end_lost: false, shift: Shift::Unmoved };
    compare(&transcripts(uncut), &uncut.cdrs, cut, allowed)
}

/// What the incident lets a party see beyond the uncut run: `trying` more
/// 100 Trying, what a call that `lost` a worker may see, the request crossing
/// a BYE relayed to its sender when the worker's last write was lost with it
/// (`end_lost`), the keepalives read under `shift`.
#[derive(Clone, Copy)]
struct Allowed {
    trying: usize,
    lost: bool,
    end_lost: bool,
    shift: Shift,
}

fn transcripts(observed: &Observed) -> BTreeMap<String, Transcript> {
    observed.parties.iter().map(|(party, seen)| (party.clone(), Transcript::of(seen))).collect()
}

/// How `cut` departs from the `expected` transcripts and CDRs.
fn compare(
    expected: &BTreeMap<String, Transcript>,
    cdrs: &BTreeMap<String, Vec<Disposition>>,
    cut: &Observed,
    allowed: Allowed,
) -> Vec<String> {
    let cut_parties = transcripts(cut);
    let none = Transcript::default();
    let names: std::collections::BTreeSet<&String> =
        expected.keys().chain(cut_parties.keys()).collect();
    let mut found = Vec::new();
    for party in names {
        let u = expected.get(party).unwrap_or(&none);
        let c = cut_parties.get(party).unwrap_or(&none);
        let losses = (allowed.trying, allowed.lost, allowed.end_lost);
        if let Some(why) = align::party_difference(u, c, losses, allowed.shift) {
            found.push(format!("{party}: {why}"));
        }
    }
    if let Some(why) = cdr_difference(cdrs, &cut.cdrs) {
        found.push(format!("CDR: {why}"));
    }
    found
}

/// How the cut run's CDRs depart from the expected ones: the records of one
/// incarnation agree, and their dispositions, one per incarnation, are the
/// expected ones. No CDR at all is the dead worker's unpublished one; the
/// cell's CDR count is judged apart.
fn cdr_difference(
    expected: &BTreeMap<String, Vec<Disposition>>,
    cut: &BTreeMap<String, Vec<Disposition>>,
) -> Option<String> {
    let mut found = Vec::new();
    for (incarnation, records) in cut {
        let first = records.first()?;
        if records.iter().any(|r| r != first) {
            let shown: Vec<String> = records.iter().map(ToString::to_string).collect();
            return Some(format!("the records of incarnation {incarnation} disagree: {shown:?}"));
        }
        found.push(first.to_string());
    }
    let mut wanted: Vec<String> =
        expected.values().filter_map(|r| r.first().map(ToString::to_string)).collect();
    wanted.sort();
    found.sort();
    (!found.is_empty() && wanted != found)
        .then(|| format!("uncut = {wanted:?}\n    cut   = {found:?}"))
}

#[cfg(test)]
mod tests;
