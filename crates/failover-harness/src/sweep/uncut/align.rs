//! Where a party's cut transcript departs from its uncut one beyond what
//! losing one worker may add (the closed list of [`super`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::transcript::{Token, Transcript};
use crate::keepalive_shift::{count_difference, Shift};

/// How `cut` departs from `uncut`, `trying` extra 100 Trying granted and the
/// keepalives read under `shift`; `None` when it does not. A call that
/// changes serving node (`trying` above zero) may answer a request crossing
/// its BYE with 481. Only a call that `lost` a worker may see a request sent
/// again, an ACK delivered late or an unreliable provisional missing; and
/// only one whose dead worker's last write never reached the survivor
/// (`end_lost`, the BYE's turn) may relay the request crossing the BYE to
/// the BYE's sender.
pub(super) fn party_difference(
    uncut: &Transcript,
    cut: &Transcript,
    (trying, lost, end_lost): (usize, bool, bool),
    shift: Shift,
) -> Option<String> {
    let crossed = if trying > 0 { ended_calls(&cut.requests) } else { HashSet::new() };
    let relayed =
        if trying > 0 && lost && end_lost { byes_sent(&cut.responses) } else { HashSet::new() };
    requests_difference(&uncut.requests, &cut.requests, lost, CrossingRelay::new(relayed))
        .or_else(|| responses_difference(&uncut.responses, &cut.responses, trying, lost, &crossed))
        .or_else(|| keepalive_difference(&uncut.keepalives, &cut.keepalives, shift))
}

/// The calls whose dialog a BYE sent to the party ended.
fn ended_calls(requests: &[Token]) -> HashSet<&str> {
    requests.iter().filter(|r| r.is_request("BYE")).map(|r| r.call.as_str()).collect()
}

/// The calls on which the party sent a BYE: it was sent the BYE's final.
fn byes_sent(responses: &[Token]) -> HashSet<&str> {
    responses
        .iter()
        .filter(|r| r.method == "BYE" && r.status().is_some_and(|s| s >= 200))
        .map(|r| r.call.as_str())
        .collect()
}

/// The request crossing a BYE that a survivor, its record lacking the BYE,
/// relays to the BYE's sender: one per call the party sent a BYE on, the
/// BYE, an ACK and a CANCEL aside, and the hop ACK of its non-2xx when it is
/// an INVITE. The sender answers it 481 from its Mortal state (RFC 5407
/// §3.2.2), which the crossing request's own sender is folded to see.
struct CrossingRelay<'a> {
    byes_sent: HashSet<&'a str>,
    /// The relayed request of each call, method and CSeq, and whether its
    /// hop ACK came.
    relayed: HashMap<&'a str, (&'a str, u32, bool)>,
}

impl<'a> CrossingRelay<'a> {
    fn new(byes_sent: HashSet<&'a str>) -> Self {
        CrossingRelay { byes_sent, relayed: HashMap::new() }
    }

    /// Whether `c` is the relayed crossing request of its call, or the hop
    /// ACK of a relayed INVITE, each taken once.
    fn admits(&mut self, c: &'a Token) -> bool {
        let call = c.call.as_str();
        if !self.byes_sent.contains(call) {
            return false;
        }
        if c.is_request("ACK") {
            return match self.relayed.get_mut(call) {
                Some((method, cseq, acked))
                    if *method == "INVITE" && *cseq == c.cseq && !*acked =>
                {
                    *acked = true;
                    true
                }
                _ => false,
            };
        }
        let crossing = !c.is_request("BYE") && !c.is_request("CANCEL");
        if crossing && !self.relayed.contains_key(call) {
            self.relayed.insert(call, (c.method.as_str(), c.cseq, false));
            return true;
        }
        false
    }
}

/// The requests compare in order, but for an expectation's optional request
/// missing, the request crossing a BYE that `relay` admits, and, when the
/// call `lost` a worker:
/// - a request sent again, once, before its call's BYE unless it is that
///   BYE: the request whose answer died with the worker;
/// - an ACK delivered later than in the uncut run, the answer of the 2xx's
///   retransmission.
fn requests_difference<'a>(
    uncut: &[Token],
    cut: &'a [Token],
    lost: bool,
    mut relay: CrossingRelay<'a>,
) -> Option<String> {
    let (mut i, mut j) = (0, 0);
    let mut late_acks: Vec<&Token> = Vec::new();
    let mut again: HashSet<String> = HashSet::new();
    while i < uncut.len() || j < cut.len() {
        let (u, c) = (uncut.get(i), cut.get(j));
        if let Some(pos) = c.and_then(|c| late_acks.iter().position(|a| a.text() == c.text())) {
            late_acks.remove(pos);
            j += 1;
        } else if u.zip(c).is_some_and(|(u, c)| u.text() == c.text()) {
            i += 1;
            j += 1;
        } else if u.is_some_and(|u| u.optional) {
            i += 1;
        } else if let Some(c) = c.filter(|c| lost && sent_again(c, &cut[..j], &again)) {
            again.insert(c.text());
            j += 1;
        } else if let Some(u) = u.filter(|u| lost && u.is_request("ACK")) {
            late_acks.push(u);
            i += 1;
        } else if c.is_some_and(|c| relay.admits(c)) {
            j += 1;
        } else {
            return Some(departure("requests", j, u, c, uncut, cut));
        }
    }
    late_acks.first().map(|ack| format!("requests: {} never delivered", ack.text()))
}

/// Whether `c`, following `earlier`, is a request sent again: a copy of an
/// earlier one, the first copy again of its kind, and sent before its call's
/// BYE unless it is that BYE.
fn sent_again(c: &Token, earlier: &[Token], again: &HashSet<String>) -> bool {
    let text = c.text();
    let ended = earlier.iter().any(|e| e.call == c.call && e.is_request("BYE"));
    earlier.iter().any(|e| e.text() == text)
        && !again.contains(&text)
        && (!ended || c.is_request("BYE"))
}

/// The responses compare transaction by transaction, but for an extra 100
/// Trying, up to `trying`; a final 481 in place of the uncut final of a
/// request, BYE aside, of a call in `crossed`, once per transaction; an
/// unreliable provisional missing when the call `lost` a worker; and an
/// expectation's optional response missing.
fn responses_difference(
    uncut: &[Token],
    cut: &[Token],
    mut trying: usize,
    lost: bool,
    crossed: &HashSet<&str>,
) -> Option<String> {
    let (mut i, mut j) = (0, 0);
    while i < uncut.len() || j < cut.len() {
        let (u, c) = (uncut.get(i), cut.get(j));
        if u.zip(c).is_some_and(|(u, c)| u.text() == c.text() || crossing_481(u, c, crossed)) {
            i += 1;
            j += 1;
        } else if trying > 0 && c.is_some_and(|c| c.status() == Some(100)) {
            trying -= 1;
            j += 1;
        } else if u.is_some_and(|u| (lost && u.is_unreliable_provisional()) || u.optional) {
            i += 1;
        } else {
            return Some(departure("responses", j, u, c, uncut, cut));
        }
    }
    None
}

/// Whether `c` is the 481 a request crossing its call's BYE drew on its
/// retransmission where the uncut run sent the final `u` of the same
/// transaction: the BYE ended the dialog and the record of the answer died
/// with the worker.
fn crossing_481(u: &Token, c: &Token, crossed: &HashSet<&str>) -> bool {
    c.status() == Some(481)
        && u.status().is_some_and(|s| s >= 200 && s != 481)
        && u.transaction() == c.transaction()
        && u.method != "BYE"
        && crossed.contains(c.call.as_str())
}

/// The keepalive OPTIONS of each dialog: as many as [`count_difference`]
/// allows under `shift`, their timing free, each sent at most twice.
fn keepalive_difference(
    uncut: &BTreeMap<(String, String), BTreeMap<u32, usize>>,
    cut: &BTreeMap<(String, String), BTreeMap<u32, usize>>,
    shift: Shift,
) -> Option<String> {
    let dialogs: BTreeSet<_> = uncut.keys().chain(cut.keys()).collect();
    for dialog in dialogs {
        let (u, c) = (uncut.get(dialog), cut.get(dialog));
        let (sent, expected) = (c.map_or(0, BTreeMap::len), u.map_or(0, BTreeMap::len));
        if let Some(why) = count_difference(expected, sent, shift) {
            return Some(format!("keepalives of dialog from={} to={}: {why}", dialog.0, dialog.1));
        }
        if let Some((cseq, copies)) = c.into_iter().flatten().find(|(_, n)| **n > 2) {
            return Some(format!("keepalive cseq {cseq} sent {copies} times"));
        }
    }
    None
}

/// A finding at `j`: `u` in the uncut run, `c` in the cut one, then both
/// sequences.
fn departure(
    what: &str,
    j: usize,
    u: Option<&Token>,
    c: Option<&Token>,
    uncut: &[Token],
    cut: &[Token],
) -> String {
    let show = |t: &[Token]| t.iter().map(Token::text).collect::<Vec<_>>();
    let token = |t: Option<&Token>| t.map_or("nothing".to_string(), Token::text);
    format!(
        "{what} {j} differ: {} in the uncut run, {} cut\n    uncut = {:?}\n    cut   = {:?}",
        token(u),
        token(c),
        show(uncut),
        show(cut)
    )
}
