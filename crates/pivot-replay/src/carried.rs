//! Carried across: a scripted party's stated violation that the system under
//! test repeats on its other leg because it relayed the party's session
//! description unchanged (`PCAP2TEST_PIVOT_V3.md` §11.1). One concern: reading
//! off the run whether the system under test's finding is the party's own.
//!
//! The system under test's finding is the party's where every one holds:
//!
//! - the rule judges the session descriptions alone (`rfc-rules`'
//!   `Rule::description_borne`);
//! - the party's finding of the rule is cancelled by its own statement;
//! - the rule found the same thing wrong in both, in the same words once the
//!   charged party and the transaction identity the two legs differ in
//!   (Call-ID, CSeq, Via branch) are erased;
//! - the system under test's offending message is the same request method, or
//!   the same status to the same method, as the party's, and carries the
//!   party's description line for line but for the origin line, which a
//!   back-to-back user agent re-originates on its own leg (RFC 3264 §8) into
//!   one well-formed line, and the order of a section's attributes;
//! - the party sent it inside the system under test's exchange, before the
//!   copy: a response after the first copy of the request the system under
//!   test's response answers; a request to the system under test, on another
//!   call, that the system had not answered with a final by the copy.
//!
//! A description the system under test changed, composed or kept from an
//! earlier exchange is its own, and its finding still gates.

use pivot_schema::bundle::RfcFinding;
use pivot_schema::violation::RfcRule;
use sip_message::sdp_diff::same_lines_but_origin;
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

/// `findings` with each of the system under test's that carries a scripted
/// party's stated violation attributed to that party: no longer gating,
/// cancelled by the party's statement, caused by the party. A finding a
/// document statement already attributed is left as it is.
pub(crate) fn attributed(
    mut findings: Vec<RfcFinding>,
    entries: &[RecordedSipEntry],
) -> Vec<RfcFinding> {
    let carried: Vec<(usize, String, String)> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.actor.is_none() && f.caused_by.is_none())
        .filter_map(|(at, copy)| {
            let copy_offence = Offence::of(copy)?;
            findings.iter().find_map(|party| {
                let actor = party.actor.as_ref()?;
                let stated = party.cancelled_by.as_ref().filter(|_| party.caused_by.is_none())?;
                carries(entries, &copy_offence, &Offence::of(party)?)
                    .then(|| (at, actor.clone(), stated.clone()))
            })
        })
        .collect();
    for (at, actor, stated) in carried {
        let finding = &mut findings[at];
        finding.gating = false;
        finding.cancelled_by = Some(format!(
            "carried: {stated}; the system under test relayed {actor}'s description unchanged"
        ));
        finding.caused_by = Some(actor);
    }
    findings
}

/// What one finding states: its rule, its words, the bind it charges, and
/// its offending entry's index in the audit's wire order (0-based).
struct Offence<'a> {
    rule: &'a str,
    detail: &'a str,
    charged: Option<&'a str>,
    at: usize,
}

impl<'a> Offence<'a> {
    /// The offence `finding` states; `None` where it names no offending entry.
    fn of(finding: &'a RfcFinding) -> Option<Offence<'a>> {
        Some(Offence {
            rule: &finding.rule,
            detail: &finding.detail,
            charged: finding.charged.as_deref(),
            at: finding.offending?.checked_sub(1)?,
        })
    }

    /// The rule's words with the charged party and the transaction identity
    /// erased: what is left is what the rule found wrong.
    fn words(&self) -> String {
        let detail = self
            .charged
            .and_then(|charged| self.detail.strip_prefix(charged))
            .and_then(|rest| rest.strip_prefix(": "))
            .unwrap_or(self.detail);
        ["callId ", "CSeq ", "branch z9hG4bK"]
            .iter()
            .fold(detail.to_string(), |text, marker| erased_after(&text, marker))
    }
}

/// Whether `copy`, the system under test's offence, is `party`'s carried
/// unchanged (module doc).
fn carries(entries: &[RecordedSipEntry], copy: &Offence<'_>, party: &Offence<'_>) -> bool {
    let (Some(sent), Some(relayed)) = (entries.get(party.at), entries.get(copy.at)) else {
        return false;
    };
    copy.rule == party.rule
        && description_borne(copy.rule)
        && copy.words() == party.words()
        && same_kind(&sent.raw, &relayed.raw)
        && same_description(&sent.raw, &relayed.raw)
        && in_exchange(entries, party.at, copy.at)
        && party.at < copy.at
}

/// Whether `rule` names a rule whose offence lies in the session descriptions.
fn description_borne(rule: &str) -> bool {
    rule.parse::<RfcRule>().is_ok_and(|rule| rule.rule().description_borne)
}

/// The same request method, or the same status to the same CSeq method.
fn same_kind(a: &[u8], b: &[u8]) -> bool {
    let same = |x: Option<String>, y: Option<String>| {
        x.zip(y).is_some_and(|(x, y)| x.eq_ignore_ascii_case(&y))
    };
    match (sniff::resp_status(a), sniff::resp_status(b)) {
        (Some(x), Some(y)) => {
            x == y && same(sniff::cseq_method_token(a), sniff::cseq_method_token(b))
        }
        (None, None) => same(sniff::req_method(a), sniff::req_method(b)),
        _ => false,
    }
}

/// Whether both carry a body, `b`'s the relay of `a`'s
/// ([`same_lines_but_origin`]).
fn same_description(a: &[u8], b: &[u8]) -> bool {
    match (sniff::body(a), sniff::body(b)) {
        (Some(x), Some(y)) => !x.is_empty() && same_lines_but_origin(x, y),
        _ => false,
    }
}

/// Whether the party's message at `sent` rides the exchange the system under
/// test's copy at `copy` relays. A response copy answers a request the system
/// under test took: the party sent its message after that request's first
/// copy. A request copy relays a request the party sent the system under test
/// on another call, which the system had answered no final by the copy.
fn in_exchange(entries: &[RecordedSipEntry], sent: usize, copy: usize) -> bool {
    let (Some(party), Some(relayed)) = (entries.get(sent), entries.get(copy)) else {
        return false;
    };
    if sniff::is_response(&relayed.raw) {
        return opened_at(entries, copy).is_some_and(|start| start <= sent);
    }
    party.to == relayed.from
        && sniff::call_id(&party.raw) != sniff::call_id(&relayed.raw)
        && entries
            .get(sent + 1..copy)
            .is_some_and(|between| !between.iter().any(|e| answers_finally(e, party)))
}

/// Just after the first copy of the request of the response at `at`'s Call-ID
/// and CSeq that its sender took; `None` where that request is not in the run.
fn opened_at(entries: &[RecordedSipEntry], at: usize) -> Option<usize> {
    let response = entries.get(at)?;
    entries[..at]
        .iter()
        .position(|e| {
            e.to == response.from && !sniff::is_response(&e.raw) && same_transaction(e, response)
        })
        .map(|i| i + 1)
}

/// Whether `e` is a final response to `request`, sent back to its sender.
fn answers_finally(e: &RecordedSipEntry, request: &RecordedSipEntry) -> bool {
    e.from == request.to
        && e.to == request.from
        && sniff::resp_status(&e.raw).is_some_and(|status| status >= 200)
        && same_transaction(e, request)
}

/// The same Call-ID, CSeq number and CSeq method.
fn same_transaction(a: &RecordedSipEntry, b: &RecordedSipEntry) -> bool {
    sniff::call_id(&a.raw) == sniff::call_id(&b.raw)
        && sniff::cseq_number(&a.raw) == sniff::cseq_number(&b.raw)
        && sniff::cseq_method_token(&a.raw) == sniff::cseq_method_token(&b.raw)
}

/// `text` with the token after each `marker`, up to a space, a comma or a
/// closing parenthesis, written `~`.
fn erased_after(text: &str, marker: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(found) = rest.find(marker) {
        let token = found + marker.len();
        out.push_str(&rest[..token]);
        out.push('~');
        rest = &rest[token..];
        rest = &rest[rest.find([' ', ',', ')']).unwrap_or(rest.len())..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[path = "carried_tests.rs"]
mod tests;
