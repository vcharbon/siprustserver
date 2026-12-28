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
//! - a request crossing a BYE answered 481 by either side; when the BYE was
//!   lost with the primary, the request carried out before the call ends,
//!   the BYE's retransmission then drawing 481 (`lost_bye` bounds it);
//! - the B2BUA's keepalive OPTIONS of a dialog shifted by a change of serving
//!   node ([`keepalive_shift`](crate::keepalive_shift));
//! - a CANCEL crossing the answer (RFC 3261 §9.1), widened by the detection
//!   time of an unannounced kill, seen from either side: the callee is
//!   answered and released, the caller answered and hanging up at once or
//!   keeping its 487, the call's one CDR saying so (`cancel_race`);
//! - the ACK the survivor's copy holds, sent once more as it takes the call.
//!   A primary that stops on purpose adds this alone, and the one request it
//!   had just sent, once more: a limitation (ADR-0089 §4) that goes from here with
//!   its cause;
//! - two CDRs of one incarnation, or none when the dead worker had not
//!   published it.
//!
//! A cell where a service deadline expired between an unannounced kill and
//! the takeover is compared up to the deadline's instant only
//! ([`differences_before`], the sweep's `service_deadline`).
//!
//! A party's transcript is every datagram delivered to it
//! (`observed`), read as `transcript` does.

mod align;
mod cancel_race;
mod lateness;
mod lost_bye;
mod observed;
mod transcript;

use std::collections::{BTreeMap, BTreeSet};

pub use lateness::{lateness, Late};
use lost_bye::Used;
use observed::Disposition;
pub use observed::Observed;
use transcript::Transcript;

use crate::incident::Incident;
use crate::keepalive_shift::Shift;

/// The changes of serving node `incident` makes in a call it leaves
/// Guaranteed: the backup serves after a killed primary, and a rebooted one
/// takes the call back; a killed backup changes none, nor do proxies that
/// disagree on a live primary, whose backup relays to it what it is routed.
/// A primary that stops on purpose changes it with no message on its way, so
/// it counts for none.
pub fn serving_changes(incident: Incident) -> usize {
    match incident {
        Incident::PrimaryKilled
        | Incident::PrimaryKilledUnannounced
        | Incident::PrimaryVanished => 1,
        Incident::PrimaryRebooted | Incident::PrimaryRestarted => 2,
        _ => 0,
    }
}

/// How `incident` moves a call it leaves Guaranteed between serving nodes,
/// as the keepalive reads it.
pub fn keepalive_shift(incident: Incident) -> Shift {
    match incident {
        Incident::PrimaryKilled
        | Incident::PrimaryKilledUnannounced
        | Incident::PrimaryVanished
        | Incident::PrimaryStopped
        | Incident::PrimaryStoppedAtOnce => Shift::TakenOver,
        Incident::PrimaryRebooted | Incident::PrimaryRestarted => Shift::Reclaimed,
        _ => Shift::Unmoved,
    }
}

/// How `cut`, struck by `incident`, departs from `uncut` beyond what losing
/// one worker may add; one line per difference, empty when none. `end_lost`:
/// the primary died with its last write unapplied at the backup, or with a
/// BYE sent to it undelivered.
pub fn differences(
    uncut: &Observed,
    cut: &Observed,
    incident: Incident,
    end_lost: bool,
) -> Vec<String> {
    let expected = transcripts(uncut);
    let allowed = Allowed::by(incident, end_lost);
    let found = compare(&expected, &uncut.cdrs, cut, allowed);
    if found.is_empty() || !incident.is_unannounced() {
        return found;
    }
    let crossed = cancel_race::crossed(&expected, &uncut.cdrs);
    if crossed.iter().any(|(parties, cdrs)| compare(parties, cdrs, cut, allowed).is_empty()) {
        return Vec::new();
    }
    found
}

/// How `cut`, struck by `incident` and whose service deadline fired from
/// `before` on (R1's exception 9), departs from `uncut` before then: the
/// datagrams each party was delivered before `before` are a start of its
/// uncut transcript, but for what losing one worker may add. What follows,
/// the CDRs included, is the deadline's.
pub fn differences_before(
    uncut: &Observed,
    cut: &Observed,
    incident: Incident,
    end_lost: bool,
    before: u64,
) -> Vec<String> {
    let allowed = Allowed::by(incident, end_lost);
    let losses = (allowed.trying, allowed.lost, allowed.end_lost);
    let none = Vec::new();
    let parties: BTreeSet<&String> = uncut.parties.keys().chain(cut.parties.keys()).collect();
    let mut found = Vec::new();
    for party in parties {
        let u = uncut.parties.get(party).unwrap_or(&none);
        let seen = cut.parties.get(party).unwrap_or(&none);
        let early: Vec<_> = seen.iter().filter(|s| s.ms < before).cloned().collect();
        let c = Transcript::of(&early);
        let mut longest = None;
        let held = (0..=u.len()).rev().any(|k| {
            let (why, _) =
                align::party_difference(&Transcript::of(&u[..k]), &c, losses, allowed.shift);
            longest = longest.take().or(why.clone());
            why.is_none()
        });
        if !held {
            let why = longest.unwrap_or_default();
            found.push(format!("{party}: before the service deadline fired: {why}"));
        }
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
/// 100 Trying, what a call that `lost` a worker may see, the rest of
/// exception 8 when the survivor may lack the call's end (`end_lost`), the
/// keepalives read under `shift`.
#[derive(Clone, Copy)]
struct Allowed {
    trying: usize,
    lost: bool,
    end_lost: bool,
    shift: Shift,
}

impl Allowed {
    /// What `incident` lets a party see, `end_lost` as [`differences`]
    /// reads it.
    fn by(incident: Incident, end_lost: bool) -> Allowed {
        Allowed {
            trying: serving_changes(incident),
            lost: incident.kills_the_primary(),
            end_lost,
            shift: keepalive_shift(incident),
        }
    }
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
    let mut used = Used::default();
    let mut found = Vec::new();
    for (party, u) in expected {
        let c = cut_parties.get(party).unwrap_or(&none);
        let losses = (allowed.trying, allowed.lost, allowed.end_lost);
        let (why, admitted) = align::party_difference(u, c, losses, allowed.shift);
        used.bye_sender_ended |= admitted.bye_sender_ended;
        used.transfer |= admitted.transfer;
        if let Some(why) = why {
            found.push(format!("{party}: {why}"));
        }
    }
    for (party, c) in cut_parties.iter().filter(|(p, _)| !expected.contains_key(*p)) {
        if used.transfer && lost_bye::transfer_leg(c) {
            continue;
        }
        let losses = (allowed.trying, allowed.lost, allowed.end_lost);
        if let (Some(why), _) = align::party_difference(&none, c, losses, allowed.shift) {
            found.push(format!("{party}: {why}"));
        }
    }
    if let Some(why) = cdr_difference(cdrs, &cut.cdrs, used) {
        found.push(format!("CDR: {why}"));
    }
    found
}

/// How the cut run's CDRs depart from the expected ones: the records of one
/// incarnation agree, and their dispositions, one per incarnation, are the
/// expected ones, or the one expected disposition stands for the one cut
/// under what exception 8 `used` ([`lost_bye::cdr_admits`]). No CDR at all
/// is the dead worker's unpublished one; the cell's CDR count is judged
/// apart.
fn cdr_difference(
    expected: &BTreeMap<String, Vec<Disposition>>,
    cut: &BTreeMap<String, Vec<Disposition>>,
    used: Used,
) -> Option<String> {
    let mut found = Vec::new();
    for (incarnation, records) in cut {
        let first = records.first()?;
        if records.iter().any(|r| r != first) {
            let shown: Vec<String> = records.iter().map(ToString::to_string).collect();
            return Some(format!("the records of incarnation {incarnation} disagree: {shown:?}"));
        }
        found.push(first);
    }
    let wanted: Vec<&Disposition> = expected.values().filter_map(|r| r.first()).collect();
    if let ([u], [c]) = (wanted.as_slice(), found.as_slice()) {
        if lost_bye::cdr_admits(u, c, used) {
            return None;
        }
    }
    let text = |d: &[&Disposition]| {
        let mut t: Vec<String> = d.iter().map(ToString::to_string).collect();
        t.sort();
        t
    };
    let (wanted, found) = (text(&wanted), text(&found));
    (!found.is_empty() && wanted != found)
        .then(|| format!("uncut = {wanted:?}\n    cut   = {found:?}"))
}

#[cfg(test)]
mod tests;
