//! The callee answers a held re-INVITE `sendrecv` (RFC 3264 §6.1,
//! `answer-direction-matches-offer`), its violation stated; the system under test's
//! 200 to the caller is its copy, carried or not.

use super::*;

const CALLER: &str = "127.0.0.1:5060";
const CALLEE: &str = "127.0.0.1:5070";
const SUT: &str = "127.0.0.1:5080";
const STATED: &str = "rfc_violations: answer-direction-matches-offer at s13 by uas1";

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
    callee_answer_with(ANSWER)
}

/// The callee's 200 answering the relayed re-INVITE with `body`.
fn callee_answer_with(body: &str) -> RecordedSipEntry {
    datagram(
        CALLEE,
        SUT,
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
         Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
        body,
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
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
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
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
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
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 4, "inactive"),
    );
    assert!(copy.gating);
}

/// The callee's violation the document does not state carries nothing over.
#[test]
fn an_unstated_violation_is_not_carried() {
    let copy = copy_after(
        &hold(ANSWER),
        callee("answer-direction-matches-offer", 3, false),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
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
        callee("answer-direction-matches-offer", 1, true),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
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
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 5, "sendonly"),
    );
    assert!(!copy.gating, "{copy:#?}");
}

/// The callee's re-INVITE on `call`, to `to`, with a body of two sessions.
fn callee_reinvite(to: &str, call: &str) -> RecordedSipEntry {
    datagram(
        CALLEE,
        to,
        &format!(
            "INVITE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-c2\r\n\
             Call-ID: {call}@example.invalid\r\nCSeq: 2 INVITE"
        ),
        TWO_SESSIONS,
    )
}

/// The system under test's INVITE to the caller with a body of two sessions.
fn sut_invite() -> RecordedSipEntry {
    datagram(
        SUT,
        CALLER,
        "INVITE sip:alice@127.0.0.1:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-a9\r\n\
         Call-ID: a@example.invalid\r\nCSeq: 1 INVITE",
        TWO_SESSIONS,
    )
}

/// The system under test's finding on its INVITE after the callee's at 1.
fn relayed_request(entries: &[RecordedSipEntry]) -> RfcFinding {
    let failure = "2 session descriptions (v= lines) — exactly one required";
    copy_after(entries, unparseable(CALLEE, 1, failure, true), unparseable(SUT, 2, failure, true))
}

/// The callee's re-INVITE the system under test relays to the caller before
/// answering it is the callee's on both legs.
#[test]
fn a_request_relayed_before_its_final_is_carried() {
    let copy = relayed_request(&[callee_reinvite(SUT, "b"), sut_invite()]);
    assert!(!copy.gating, "{copy:#?}");
    assert_eq!(copy.caused_by.as_deref(), Some("uas1"));
}

/// A request on the copy's own call is no other leg's the system relays.
#[test]
fn a_request_on_the_copys_call_is_not_carried() {
    assert!(relayed_request(&[callee_reinvite(SUT, "a"), sut_invite()]).gating);
}

/// A request the system under test never received is none it relays.
#[test]
fn a_request_sent_elsewhere_is_not_carried() {
    assert!(relayed_request(&[callee_reinvite(CALLER, "b"), sut_invite()]).gating);
}

/// A 183 the system under test sends is no relay of the callee's 200.
#[test]
fn another_status_is_not_carried() {
    let provisional = datagram(
        SUT,
        CALLER,
        "SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a2\r\n\
         Call-ID: a@example.invalid\r\nCSeq: 2 INVITE",
        ANSWER,
    );
    let entries = vec![caller_reinvite(), relayed_reinvite(), callee_answer(), provisional];
    let copy = copy_after(
        &entries,
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
}

/// The system under test's answer sent before the callee's is not its relay.
#[test]
fn an_answer_sent_before_the_partys_is_not_carried() {
    let entries = vec![caller_reinvite(), relayed_reinvite(), sut_answer(ANSWER), callee_answer()];
    let copy = copy_after(
        &entries,
        callee("answer-direction-matches-offer", 4, true),
        finding("answer-direction-matches-offer", SUT, 3, "sendonly"),
    );
    assert!(copy.gating);
}

/// A party finding the run already reads as caused by another is no
/// statement of its own to carry.
#[test]
fn a_party_finding_caused_by_another_is_not_carried() {
    let relayed = RfcFinding {
        caused_by: Some("uac1".into()),
        ..callee("answer-direction-matches-offer", 3, true)
    };
    let copy = copy_after(
        &hold(ANSWER),
        relayed,
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
    );
    assert!(copy.gating);
}

/// A section's attributes in another order are the callee's answer still.
#[test]
fn an_answer_with_its_attributes_reordered_is_carried() {
    let ordered = format!("{ANSWER}a=rtpmap:0 PCMU/8000\r\n");
    let reordered = ANSWER.replace("a=sendrecv\r\n", "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n");
    let entries = vec![
        caller_reinvite(),
        relayed_reinvite(),
        callee_answer_with(&ordered),
        sut_answer(&reordered),
    ];
    let copy = copy_after(
        &entries,
        callee("answer-direction-matches-offer", 3, true),
        finding("answer-direction-matches-offer", SUT, 4, "sendonly"),
    );
    assert!(!copy.gating, "{copy:#?}");
}

/// `sdp-origin-continuity` as the audit words it, `charged` sending
/// `origin` after `prior`.
fn origin_jump(charged: &str, offending: usize, origin: &str, prior: &str) -> RfcFinding {
    let party = charged == CALLEE;
    RfcFinding {
        detail: format!(
            "{charged}: Sent \"{origin}\" after \"{prior}\" on the same dialog (callId x, CSeq \
             {offending}) — the description changed but sess-version went 2 → 4 (expected \
             exactly 3) — RFC 4566 §5.2 / RFC 3264 §8"
        ),
        gating: !party,
        actor: party.then(|| "uas1".to_string()),
        cancelled_by: party.then(|| STATED.to_string()),
        ..finding("sdp-origin-continuity", charged, offending, "sendonly")
    }
}

const BOB_2: &str = "o=bob 2808844564 2 IN IP4 192.0.2.20";
const BOB_4: &str = "o=bob 2808844564 4 IN IP4 192.0.2.20";

/// The callee skips a version and the system under test relays its origin
/// as sent: the jump is the callee's on both legs.
#[test]
fn an_origin_jump_relayed_as_sent_is_carried() {
    let jumped = ANSWER.replace(BOB_2, BOB_4);
    let entries = vec![
        caller_reinvite(),
        relayed_reinvite(),
        callee_answer_with(&jumped),
        sut_answer(&jumped),
    ];
    let copy = copy_after(
        &entries,
        origin_jump(CALLEE, 3, BOB_4, BOB_2),
        origin_jump(SUT, 4, BOB_4, BOB_2),
    );
    assert!(!copy.gating, "{copy:#?}");
}

/// The system under test writes its own origin and skips a version of it:
/// the jump is its own, whatever the callee's.
#[test]
fn an_origin_jump_the_system_writes_gates() {
    let jumped = ANSWER.replace(BOB_2, BOB_4);
    let own = ANSWER.replace(BOB_2, "o=b2bua 7 4 IN IP4 192.0.2.1");
    let entries =
        vec![caller_reinvite(), relayed_reinvite(), callee_answer_with(&jumped), sut_answer(&own)];
    let copy = copy_after(
        &entries,
        origin_jump(CALLEE, 3, BOB_4, BOB_2),
        origin_jump(SUT, 4, "o=b2bua 7 4 IN IP4 192.0.2.1", "o=b2bua 7 2 IN IP4 192.0.2.1"),
    );
    assert!(copy.gating);
}
