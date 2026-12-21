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
//!   back-to-back user agent re-originates on its own leg (RFC 3264 §8), and
//!   the order of a section's attributes;
//! - the party sent it inside the system under test's exchange: after the
//!   request the system under test's response answers, or after its previous
//!   request of the method on its call; and before the copy.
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
        && window_start(entries, copy.at).is_some_and(|start| start <= party.at)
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

/// Whether both carry a body, the same lines but for the origin line.
fn same_description(a: &[u8], b: &[u8]) -> bool {
    match (sniff::body(a), sniff::body(b)) {
        (Some(x), Some(y)) => !x.is_empty() && same_lines_but_origin(x, y),
        _ => false,
    }
}

/// The first index of the exchange the entry at `at` rides at its sender:
/// for a response, just after the request of its Call-ID and CSeq the sender
/// took; for a request, just after the sender's previous request of the
/// method on its Call-ID, else the run's start. `None` where a response's
/// request is not in the run.
fn window_start(entries: &[RecordedSipEntry], at: usize) -> Option<usize> {
    let copy = entries.get(at)?;
    let call = sniff::call_id(&copy.raw);
    let earlier = entries[..at].iter().enumerate().rev();
    let on_call = |e: &RecordedSipEntry| sniff::call_id(&e.raw) == call;
    if sniff::is_response(&copy.raw) {
        let (seq, method) = (sniff::cseq_number(&copy.raw), sniff::cseq_method_token(&copy.raw));
        return earlier
            .filter(|(_, e)| e.to == copy.from && on_call(e) && !sniff::is_response(&e.raw))
            .find(|(_, e)| {
                sniff::cseq_number(&e.raw) == seq && sniff::cseq_method_token(&e.raw) == method
            })
            .map(|(i, _)| i + 1);
    }
    let method = sniff::req_method(&copy.raw);
    Some(
        earlier
            .filter(|(_, e)| e.from == copy.from && on_call(e))
            .find(|(_, e)| sniff::req_method(&e.raw) == method)
            .map_or(0, |(i, _)| i + 1),
    )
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
