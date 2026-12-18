//! Where a party's cut transcript departs from its uncut one beyond what
//! losing one worker may add (the closed list of [`super`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::transcript::{Token, Transcript};
use crate::keepalive_shift::{count_difference, Shift};

/// How `cut` departs from `uncut`, `trying` extra 100 Trying granted and the
/// keepalives read under `shift`; `None` when it does not.
pub(super) fn party_difference(
    uncut: &Transcript,
    cut: &Transcript,
    trying: usize,
    shift: Shift,
) -> Option<String> {
    requests_difference(&uncut.requests, &cut.requests)
        .or_else(|| responses_difference(&uncut.responses, &cut.responses, trying))
        .or_else(|| keepalive_difference(&uncut.keepalives, &cut.keepalives, shift))
}

/// The requests compare in order, but for:
/// - a request sent again, once, before its call's BYE unless it is that
///   BYE: the request whose answer died with the worker;
/// - an ACK delivered later than in the uncut run, the answer of the 2xx's
///   retransmission;
/// - an expectation's optional request missing.
fn requests_difference(uncut: &[Token], cut: &[Token]) -> Option<String> {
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
        } else if let Some(c) = c.filter(|c| sent_again(c, &cut[..j], &again)) {
            again.insert(c.text());
            j += 1;
        } else if let Some(u) = u.filter(|u| u.is_request("ACK")) {
            late_acks.push(u);
            i += 1;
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
/// Trying, up to `trying`; an unreliable provisional missing; and an
/// expectation's optional response missing.
fn responses_difference(uncut: &[Token], cut: &[Token], mut trying: usize) -> Option<String> {
    let (mut i, mut j) = (0, 0);
    while i < uncut.len() || j < cut.len() {
        let (u, c) = (uncut.get(i), cut.get(j));
        if u.zip(c).is_some_and(|(u, c)| u.text() == c.text()) {
            i += 1;
            j += 1;
        } else if trying > 0 && c.is_some_and(|c| c.status() == Some(100)) {
            trying -= 1;
            j += 1;
        } else if u.is_some_and(|u| u.is_unreliable_provisional() || u.optional) {
            i += 1;
        } else {
            return Some(departure("responses", j, u, c, uncut, cut));
        }
    }
    None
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
