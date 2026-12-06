//! What the parties of a cell observed, and its comparison with the uncut run
//! of the same shape: a Guaranteed cell's parties see what they would have
//! seen with no loss (ADR-0055 §11), but for the closed list of what losing
//! one worker may add:
//!
//! - one more 100 Trying per change of serving node;
//! - an unreliable provisional the cut run never delivered, a 100 included;
//! - one request the cluster sends a party twice;
//! - two CDRs of one incarnation, or none when the dead worker had not
//!   published it.
//!
//! An answer drawn by the sender's retransmission rather than its first send
//! changes no token. A party's transcript is every datagram delivered to its
//! address, tokenised as the oracle does ([`crate::oracle`]), a datagram
//! byte-identical to one the party observed before folded as a rung of its
//! ladder: the oracle's fold, widened to ladders that interleave, as those of
//! two open transactions do. The
//! tags and CSeq numbers a node draws are compared by where they first
//! appear, so a survivor that draws its own identifiers where the dead
//! worker would have drawn compares equal, while an identifier that changes
//! inside a dialog does not.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;

use b2bua::cdr::CdrRecord;
use sip_net_testkit::{CaptureIndex, Kind, RecordedSipEntry};

use crate::incident::Incident;
use crate::oracle::{request_token, response_token};

/// One datagram a party observed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    kind: Kind,
    call_id: String,
    cseq: u32,
    from_tag: String,
    to_tag: String,
    /// A provisional carrying an RSeq (RFC 3262 §7.1).
    reliable: bool,
}

impl Seen {
    fn is_trying(&self) -> bool {
        self.kind == Kind::Response(100)
    }

    fn is_unreliable_provisional(&self) -> bool {
        matches!(self.kind, Kind::Response(100..=199)) && !self.reliable
    }

    fn is_request(&self) -> bool {
        matches!(self.kind, Kind::Request(_))
    }
}

/// What every party of a run observed, and the call's CDRs.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// Each party's datagrams, in delivery order, each datagram once.
    parties: BTreeMap<String, Vec<Seen>>,
    /// The disposition of each CDR the call left, by incarnation.
    cdrs: BTreeMap<String, Vec<String>>,
}

impl Observed {
    /// What `parties`, each named with its address, were delivered in
    /// `entries`, and the dispositions of `cdrs`.
    pub fn of(
        entries: Vec<RecordedSipEntry>,
        parties: &[(&str, SocketAddr)],
        cdrs: &[CdrRecord],
    ) -> Observed {
        let capture = CaptureIndex::new(entries);
        let mut delivered: Vec<_> = capture
            .iter()
            .filter(|(_, e, _)| e.delivered)
            .filter_map(|(_, e, m)| Some((parties.iter().find(|(_, a)| *a == e.to)?.0, e, m)))
            .collect();
        delivered.sort_by_key(|(_, e, _)| (e.received_ms.unwrap_or(e.sent_ms), e.seq));
        let mut observed = Observed::default();
        let mut earlier: HashSet<(&str, &[u8])> = HashSet::new();
        for (party, entry, m) in delivered {
            if !earlier.insert((party, &entry.raw)) {
                continue;
            }
            observed.parties.entry(party.to_string()).or_default().push(Seen {
                kind: m.kind.clone(),
                call_id: m.call_id.clone(),
                cseq: m.cseq,
                from_tag: m.from_tag.clone().unwrap_or_default(),
                to_tag: m.to_tag.clone().unwrap_or_default(),
                reliable: m.rseq.is_some(),
            });
        }
        for cdr in cdrs {
            observed.cdrs.entry(cdr.incarnation.clone()).or_default().push(disposition(cdr));
        }
        observed
    }
}

/// What a CDR says of the call's outcome: why it ended, and where each leg
/// stood.
fn disposition(cdr: &CdrRecord) -> String {
    let ended = cdr.termination.as_ref().map_or("-".to_string(), |t| format!("{:?}", t.cause));
    let b_legs: Vec<_> =
        cdr.b_legs.iter().map(|b| format!("{:?}/{:?}", b.state, b.disposition)).collect();
    format!("ended {ended}; a-leg {:?}; b-legs [{}]", cdr.a_leg.state, b_legs.join(", "))
}

/// The changes of serving node `incident` makes in a call it leaves
/// Guaranteed: the backup serves after a killed primary, and a rebooted one
/// takes the call back; a killed backup changes none.
pub fn serving_changes(incident: Incident) -> usize {
    match incident {
        Incident::PrimaryKilled | Incident::PrimaryKilledUnannounced => 1,
        Incident::PrimaryRebooted => 2,
        _ => 0,
    }
}

/// How `cut` departs from `uncut` beyond what losing one worker may add,
/// `serving_changes` changes of serving node granting each party as many
/// extra 100 Trying; one line per difference, empty when none.
pub fn differences(uncut: &Observed, cut: &Observed, serving_changes: usize) -> Vec<String> {
    let mut found = Vec::new();
    let mut twice_left = 1;
    let names: BTreeSet<&String> = uncut.parties.keys().chain(cut.parties.keys()).collect();
    for party in names {
        let u = tokens(uncut.parties.get(party).map_or(&[], Vec::as_slice));
        let c = tokens(cut.parties.get(party).map_or(&[], Vec::as_slice));
        if let Some(why) = party_difference(&u, &c, serving_changes, &mut twice_left) {
            found.push(format!("{party}: {why}"));
        }
    }
    if let Some(why) = cdr_difference(&uncut.cdrs, &cut.cdrs) {
        found.push(format!("CDR: {why}"));
    }
    found
}

/// A party's tokens, each with the datagram it reads, its drawn identifiers
/// named by first appearance: tags `t1`, `t2`, … and each CSeq as its offset
/// from the first one its sender's stream carried.
fn tokens(seen: &[Seen]) -> Vec<(String, &Seen)> {
    let mut tags: HashMap<&str, String> = HashMap::new();
    let mut streams: HashMap<(&str, &str), u32> = HashMap::new();
    seen.iter()
        .map(|s| {
            let first = *streams.entry((&s.call_id, &s.from_tag)).or_insert(s.cseq);
            let cseq = s.cseq.wrapping_sub(first);
            let token = match &s.kind {
                Kind::Request(method) => {
                    let from = name_of(&s.from_tag, &mut tags);
                    let to = name_of(&s.to_tag, &mut tags);
                    request_token(method.as_str(), cseq, &from, &to)
                }
                Kind::Response(status) => response_token(*status, cseq),
            };
            (token, s)
        })
        .collect()
}

/// The name of `tag` in `tags`, given by first appearance; an absent tag has
/// none.
fn name_of<'a>(tag: &'a str, tags: &mut HashMap<&'a str, String>) -> String {
    if tag.is_empty() {
        return String::new();
    }
    let next = tags.len() + 1;
    tags.entry(tag).or_insert_with(|| format!("t{next}")).clone()
}

/// Where a party's `cut` tokens depart from its `uncut` ones beyond what
/// losing one worker may add: an extra 100 Trying, up to `trying_left`; an unreliable
/// provisional missing; a request again, up to `twice_left` over the cell.
fn party_difference(
    uncut: &[(String, &Seen)],
    cut: &[(String, &Seen)],
    mut trying_left: usize,
    twice_left: &mut usize,
) -> Option<String> {
    let (mut i, mut j) = (0, 0);
    while i < uncut.len() || j < cut.len() {
        let (u, c) = (uncut.get(i), cut.get(j));
        let again = |c: &(String, &Seen)| cut[..j].iter().any(|earlier| earlier.0 == c.0);
        if u.zip(c).is_some_and(|(u, c)| u.0 == c.0) {
            i += 1;
            j += 1;
        } else if trying_left > 0 && c.is_some_and(|c| c.1.is_trying()) {
            trying_left -= 1;
            j += 1;
        } else if u.is_some_and(|u| u.1.is_unreliable_provisional()) {
            i += 1;
        } else if *twice_left > 0 && c.is_some_and(|c| c.1.is_request() && again(c)) {
            *twice_left -= 1;
            j += 1;
        } else {
            let show = |t: &[(String, &Seen)]| t.iter().map(|t| t.0.clone()).collect::<Vec<_>>();
            let token =
                |t: Option<&(String, &Seen)>| t.map_or("nothing", |t| t.0.as_str()).to_owned();
            return Some(format!(
                "token {j} differs: {} in the uncut run, {} cut\n    uncut = {:?}\n    cut   = {:?}",
                token(u),
                token(c),
                show(uncut),
                show(cut)
            ));
        }
    }
    None
}

/// How the cut run's CDRs depart from the uncut run's: the records of one
/// incarnation agree, and their dispositions, one per incarnation, are the
/// uncut run's. No CDR at all is the dead worker's unpublished one; the
/// cell's CDR count is judged apart.
fn cdr_difference(
    uncut: &BTreeMap<String, Vec<String>>,
    cut: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let mut found = Vec::new();
    for (incarnation, records) in cut {
        let first = records.first()?;
        if records.iter().any(|r| r != first) {
            return Some(format!("the records of incarnation {incarnation} disagree: {records:?}"));
        }
        found.push(first.clone());
    }
    let mut expected: Vec<String> = uncut.values().filter_map(|r| r.first().cloned()).collect();
    expected.sort();
    found.sort();
    (!found.is_empty() && expected != found)
        .then(|| format!("uncut = {expected:?}\n    cut   = {found:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(kind: Kind, cseq: u32, from: &str, to: &str) -> Seen {
        Seen {
            kind,
            call_id: "c1".into(),
            cseq,
            from_tag: from.into(),
            to_tag: to.into(),
            reliable: false,
        }
    }

    fn req(method: &str, cseq: u32, from: &str, to: &str) -> Seen {
        seen(Kind::Request(method.into()), cseq, from, to)
    }

    fn resp(status: u16, cseq: u32) -> Seen {
        seen(Kind::Response(status), cseq, "a", "")
    }

    fn observed(alice: Vec<Seen>, bob: Vec<Seen>, cdrs: &[(&str, &str)]) -> Observed {
        let mut o = Observed::default();
        o.parties.insert("alice".into(), alice);
        o.parties.insert("bob".into(), bob);
        for (incarnation, disposition) in cdrs {
            o.cdrs.entry((*incarnation).into()).or_default().push((*disposition).into());
        }
        o
    }

    fn caller() -> Vec<Seen> {
        vec![resp(100, 7), resp(180, 7), resp(200, 7), resp(200, 8)]
    }

    fn callee(tag: &str, first: u32) -> Vec<Seen> {
        vec![
            req("INVITE", first, tag, ""),
            req("ACK", first, tag, "b"),
            req("BYE", first + 1, tag, "b"),
        ]
    }

    fn uncut() -> Observed {
        observed(caller(), callee("x", 1), &[("i1", "ended RemoteBye")])
    }

    fn differs(cut: &Observed, changes: usize) -> Vec<String> {
        differences(&uncut(), cut, changes)
    }

    #[test]
    fn the_uncut_run_is_its_own_match() {
        assert_eq!(differs(&uncut(), 0), Vec::<String>::new());
    }

    /// A survivor that draws its own tag and CSeq start for a request the
    /// dead worker never sent compares equal; a tag that changes inside the
    /// dialog does not.
    #[test]
    fn drawn_identifiers_compare_by_first_appearance() {
        let drawn_elsewhere = observed(caller(), callee("y", 40), &[("i1", "ended RemoteBye")]);
        assert!(differs(&drawn_elsewhere, 0).is_empty());
        let mut reminted = callee("x", 1);
        reminted[2].from_tag = "z".into();
        let cut = observed(caller(), reminted, &[("i1", "ended RemoteBye")]);
        assert!(differs(&cut, 0)[0].starts_with("bob: token 2 differs"), "{:?}", differs(&cut, 0));
    }

    #[test]
    fn one_more_trying_per_change_of_serving_node() {
        let mut alice = caller();
        alice.insert(2, resp(100, 7));
        let cut = observed(alice, callee("x", 1), &[("i1", "ended RemoteBye")]);
        assert!(differs(&cut, 1).is_empty());
        assert_eq!(differs(&cut, 0).len(), 1, "no change of serving node, no extra 100");
    }

    #[test]
    fn a_lost_unreliable_provisional_folds_and_a_reliable_one_does_not() {
        let lost = |i: usize, reliable: bool| {
            let mut uncut = uncut();
            let alice = uncut.parties.get_mut("alice").unwrap();
            alice[i].reliable = reliable;
            let mut cut = uncut.clone();
            cut.parties.get_mut("alice").unwrap().remove(i);
            differences(&uncut, &cut, 0)
        };
        assert!(lost(0, false).is_empty(), "a lost 100");
        assert!(lost(1, false).is_empty(), "a lost 180");
        assert_eq!(lost(1, true).len(), 1, "a reliable 180 is never lost");
        assert_eq!(lost(2, false).len(), 1, "a final is never lost");
    }

    #[test]
    fn one_request_sent_twice_in_the_cell() {
        let mut bob = callee("x", 1);
        bob.insert(2, req("ACK", 1, "x", "b"));
        let cut = observed(caller(), bob.clone(), &[("i1", "ended RemoteBye")]);
        assert!(differs(&cut, 0).is_empty());
        bob.push(req("BYE", 2, "x", "b"));
        let twice = observed(caller(), bob, &[("i1", "ended RemoteBye")]);
        assert_eq!(differs(&twice, 0).len(), 1, "a second request again");
    }

    #[test]
    fn an_extra_or_missing_final_differs() {
        let mut alice = caller();
        alice.push(resp(481, 9));
        let cut = observed(alice, callee("x", 1), &[("i1", "ended RemoteBye")]);
        assert!(differs(&cut, 1)[0].starts_with("alice: token 4 differs"));
        let cut = observed(caller(), callee("x", 1)[..2].to_vec(), &[("i1", "ended RemoteBye")]);
        assert!(differs(&cut, 1)[0].starts_with("bob: "));
    }

    #[test]
    fn cdrs_dedupe_on_incarnation_then_compare_their_disposition() {
        let two = observed(
            caller(),
            callee("x", 1),
            &[("i9", "ended RemoteBye"), ("i9", "ended RemoteBye")],
        );
        assert!(differs(&two, 0).is_empty(), "two CDRs of one incarnation");
        let lost = observed(caller(), callee("x", 1), &[]);
        assert!(differs(&lost, 0).is_empty(), "the dead worker's unpublished CDR");
        let other = observed(caller(), callee("x", 1), &[("i1", "ended Timeout")]);
        assert!(differs(&other, 0)[0].starts_with("CDR: "));
        let disagree = observed(
            caller(),
            callee("x", 1),
            &[("i1", "ended RemoteBye"), ("i1", "ended Timeout")],
        );
        assert!(differs(&disagree, 0)[0].contains("disagree"));
        let reborn = observed(
            caller(),
            callee("x", 1),
            &[("i1", "ended RemoteBye"), ("i2", "ended RemoteBye")],
        );
        assert_eq!(differs(&reborn, 0).len(), 1, "a second incarnation is a second call");
    }
}
