//! The callee answers a held re-INVITE `sendrecv` (RFC 3264 §6.1,
//! `direction-pair-valid`), its violation stated; the system under test's
//! 200 to the caller is its copy, carried or not.

use super::*;

const CALLER: &str = "127.0.0.1:5060";
const CALLEE: &str = "127.0.0.1:5070";
const SUT: &str = "127.0.0.1:5080";
const STATED: &str = "rfc_violations: direction-pair-valid at s13 by uas1";

const HOLD_OFFER: &str = "v=0\r\no=alice 2890844526 2 IN IP4 192.0.2.10\r\ns=-\r\n\
                          c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n\
                          a=sendonly\r\n";
const ANSWER: &str = "v=0\r\no=bob 2808844564 2 IN IP4 192.0.2.20\r\ns=-\r\n\
                      c=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n\
                      a=sendrecv\r\n";

fn datagram(from: &str, to: &str, head: &str, body: &str) -> RecordedSipEntry {
    let raw = format!(
        "{head}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    RecordedSipEntry {
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
        raw: raw.into_bytes(),
        sent_ms: 0,
        received_ms: Some(1),
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: None,
        to_lane: None,
        seq: 0,
    }
}

fn caller_reinvite() -> RecordedSipEntry {
    datagram(
        CALLER,
        SUT,
        "INVITE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a2\r\n\
         Call-ID: a@example.invalid\r\nCSeq: 2 INVITE",
        HOLD_OFFER,
    )
}

fn relayed_reinvite() -> RecordedSipEntry {
    datagram(
        SUT,
        CALLEE,
        "INVITE sip:bob@127.0.0.1:5070 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
         Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
        HOLD_OFFER,
    )
}

fn callee_answer() -> RecordedSipEntry {
    datagram(
        CALLEE,
        SUT,
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
         Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
        ANSWER,
    )
}

fn sut_answer(body: &str) -> RecordedSipEntry {
    datagram(
        SUT,
        CALLER,
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a2\r\n\
         Call-ID: a@example.invalid\r\nCSeq: 2 INVITE",
        body,
    )
}

/// The rule's finding as the audit writes it, `offending` 1-based, the
/// offer's direction as the rule read it on that leg.
fn finding(rule: &str, charged: &str, offending: usize, offered: &str) -> RfcFinding {
    RfcFinding {
        rule: rule.into(),
        lane: charged.into(),
        detail: format!(
            "{charged}: Answer direction invalid for the offer's at 1 stream position(s) — \
             m=[0] answer 'sendrecv' invalid for offer '{offered}' (callId x, CSeq {offending}) \
             — RFC 3264 §6.1 / RFC3264-MUST-023"
        ),
        advisory: false,
        gating: true,
        offending: Some(offending),
        offending_message: None,
        charged: Some(charged.into()),
        actor: None,
        cancelled_by: None,
        caused_by: None,
        source_fault: false,
        unjudged: None,
    }
}

/// The callee's finding at `offending`, stated (cancelled) or a source fault.
fn callee(rule: &str, offending: usize, stated: bool) -> RfcFinding {
    RfcFinding {
        gating: false,
        actor: Some("uas1".into()),
        cancelled_by: stated.then(|| STATED.to_string()),
        source_fault: !stated,
        ..finding(rule, CALLEE, offending, "sendonly")
    }
}

/// The system under test's finding after the pass, the callee's before it.
fn copy_after(entries: &[RecordedSipEntry], party: RfcFinding, copy: RfcFinding) -> RfcFinding {
    attributed(vec![party, copy], entries).remove(1)
}

fn hold(sut_body: &str) -> Vec<RecordedSipEntry> {
    vec![caller_reinvite(), relayed_reinvite(), callee_answer(), sut_answer(sut_body)]
}

/// A B2BUA re-originates `o=` on its own leg (RFC 3264 §8): the rest carried
/// unchanged is the callee's answer.
#[test]
fn the_callees_answer_under_another_origin_is_carried() {
    let reoriginated = ANSWER.replace("o=bob 2808844564 2 ", "o=b2bua 7 9 ");
    let copy = copy_after(
        &hold(&reoriginated),
        callee("direction-pair-valid", 3, true),
        finding("direction-pair-valid", SUT, 4, "sendonly"),
    );
    assert!(!copy.gating);
    assert_eq!(copy.caused_by.as_deref(), Some("uas1"));
}

/// Any line the system under test changed makes the description its own.
#[test]
fn a_description_the_system_changed_gates() {
    let moved = ANSWER.replace("m=audio 49172", "m=audio 40000");
    let copy = copy_after(
        &hold(&moved),
        callee("direction-pair-valid", 3, true),
        finding("direction-pair-valid", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
    assert_eq!((copy.caused_by, copy.cancelled_by), (None, None));
}

/// The callee's answer fits no offer the caller made: the system under test
/// offered the callee otherwise (`inactive`), and the rule says so.
#[test]
fn a_violation_judged_against_another_offer_gates() {
    let copy = copy_after(
        &hold(ANSWER),
        callee("direction-pair-valid", 3, true),
        finding("direction-pair-valid", SUT, 4, "inactive"),
    );
    assert!(copy.gating);
}

/// The callee's violation the document does not state carries nothing over.
#[test]
fn an_unstated_violation_is_not_carried() {
    let copy = copy_after(
        &hold(ANSWER),
        callee("direction-pair-valid", 3, false),
        finding("direction-pair-valid", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
}

/// An answer the callee sent before the caller's re-INVITE reached the
/// system under test is one it kept, not one it relayed in this exchange.
#[test]
fn an_answer_from_before_the_exchange_is_kept_not_carried() {
    let entries = vec![callee_answer(), caller_reinvite(), relayed_reinvite(), sut_answer(ANSWER)];
    let copy = copy_after(
        &entries,
        callee("direction-pair-valid", 1, true),
        finding("direction-pair-valid", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
}

/// Only a rule that judges the descriptions alone crosses: a fault the same
/// bytes show of another rule is the system under test's.
#[test]
fn a_rule_reading_more_than_the_descriptions_is_not_carried() {
    let copy = copy_after(
        &hold(ANSWER),
        callee("no-new-offer-while-offer-pending", 3, true),
        finding("no-new-offer-while-offer-pending", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
}

const TWO_SESSIONS: &str = "v=0\r\nv=0\r\no=bob 2808844564 3 IN IP4 192.0.2.20\r\ns=-\r\n\
                            c=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n";
const VERSION_ONE: &str = "v=1\r\no=bob 2808844564 2 IN IP4 192.0.2.20\r\ns=-\r\n\
                           c=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n";

fn unparseable(charged: &str, offending: usize, failure: &str, stated: bool) -> RfcFinding {
    let party = charged == CALLEE;
    RfcFinding {
        detail: format!(
            "{charged}: Sent an SDP body that fails the RFC 3264 / RFC 4566 grammar check: \
             {failure} (callId x)"
        ),
        gating: !party,
        actor: party.then(|| "uas1".to_string()),
        cancelled_by: (party && stated).then(|| STATED.to_string()),
        ..finding("sdp-body-parseable", charged, offending, "sendonly")
    }
}

/// The callee's re-INVITE the system under test refused (488) is no exchange
/// it relays; its later INVITE to the caller carrying that refused
/// description is its own.
#[test]
fn a_refused_request_is_not_carried_onto_a_later_request() {
    let entries = vec![
        datagram(
            CALLEE,
            SUT,
            "INVITE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-c2\r\n\
             Call-ID: b@example.invalid\r\nCSeq: 2 INVITE",
            TWO_SESSIONS,
        ),
        datagram(
            SUT,
            CALLEE,
            "SIP/2.0 488 Not Acceptable Here\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-c2\r\n\
             Call-ID: b@example.invalid\r\nCSeq: 2 INVITE",
            "",
        ),
        datagram(
            SUT,
            CALLER,
            "INVITE sip:alice@127.0.0.1:5060 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-a9\r\n\
             Call-ID: a@example.invalid\r\nCSeq: 1 INVITE",
            TWO_SESSIONS,
        ),
    ];
    let failure = "2 session descriptions (v= lines) — exactly one required";
    let copy = copy_after(
        &entries,
        unparseable(CALLEE, 1, failure, true),
        unparseable(SUT, 3, failure, true),
    );
    assert!(copy.gating, "{copy:#?}");
}

/// The system under test drops the `o=` line of the callee's unparseable
/// answer: the grammar finding names the callee's first fault only, so the
/// dropped origin is the system's own.
#[test]
fn a_dropped_origin_under_a_stated_grammar_fault_gates() {
    let dropped = VERSION_ONE.replace("o=bob 2808844564 2 IN IP4 192.0.2.20\r\n", "");
    let entries = vec![
        caller_reinvite(),
        relayed_reinvite(),
        datagram(
            CALLEE,
            SUT,
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
         Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
            VERSION_ONE,
        ),
        sut_answer(&dropped),
    ];
    let failure = "unexpected v= value 'v=1' (expected v=0)";
    let copy = copy_after(
        &entries,
        unparseable(CALLEE, 3, failure, true),
        unparseable(SUT, 4, failure, true),
    );
    assert!(copy.gating, "{copy:#?}");
}

/// The caller retransmits its re-INVITE after the callee answered: the
/// exchange opened at the request's first copy, so the relayed answer is
/// still the callee's.
#[test]
fn a_retransmitted_request_keeps_the_exchange_open_at_its_first_copy() {
    let entries = vec![
        caller_reinvite(),
        relayed_reinvite(),
        callee_answer(),
        caller_reinvite(),
        sut_answer(ANSWER),
    ];
    let copy = copy_after(
        &entries,
        callee("direction-pair-valid", 3, true),
        finding("direction-pair-valid", SUT, 5, "sendonly"),
    );
    assert!(!copy.gating, "{copy:#?}");
}
