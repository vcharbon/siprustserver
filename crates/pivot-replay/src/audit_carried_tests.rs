//! A scripted party's stated SDP violation, carried by the system under test
//! onto its other leg (RFC 3264 §6.1, `answer-direction-matches-offer`): the callee
//! answers a held re-INVITE `sendrecv`, and the B2BUA relays that answer to
//! the caller.

use super::*;

const CALLER: &str = "127.0.0.1:5060";
const CALLEE: &str = "127.0.0.1:5070";
const SUT: &str = "127.0.0.1:5080";
const RULE: &str = "answer-direction-matches-offer";
const STATED: &str = "rfc_violations: answer-direction-matches-offer at s13 by uas1";

const HOLD_OFFER: &str = "v=0\r\no=alice 2890844526 2 IN IP4 192.0.2.10\r\ns=-\r\n\
                          c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n\
                          a=sendonly\r\n";
const ANSWER: &str = "v=0\r\no=bob 2808844564 2 IN IP4 192.0.2.20\r\ns=-\r\n\
                      c=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n\
                      a=sendrecv\r\n";

/// One datagram of the run, `from` → `to`, its body under `Content-Length`.
fn datagram(from: &str, to: &str, head: &str, body: &str) -> RecordedSipEntry {
    let raw = format!(
        "{head}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    RecordedSipEntry {
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
        raw: raw.into_bytes(),
        ..entry(from)
    }
}

/// The caller's held re-INVITE, its relay to the callee, the callee's answer,
/// and the system under test's 200 to the caller carrying `relayed`.
fn hold(relayed: &str) -> Vec<RecordedSipEntry> {
    vec![
        datagram(
            CALLER,
            SUT,
            "INVITE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a2\r\n\
             Call-ID: a@example.invalid\r\nCSeq: 2 INVITE",
            HOLD_OFFER,
        ),
        datagram(
            SUT,
            CALLEE,
            "INVITE sip:bob@127.0.0.1:5070 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
             Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
            HOLD_OFFER,
        ),
        datagram(
            CALLEE,
            SUT,
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-b7\r\n\
             Call-ID: b@example.invalid\r\nCSeq: 7 INVITE",
            ANSWER,
        ),
        datagram(
            SUT,
            CALLER,
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-a2\r\n\
             Call-ID: a@example.invalid\r\nCSeq: 2 INVITE",
            relayed,
        ),
    ]
}

/// The rule's finding against `charged`, whose offending entry is the
/// `offending`th (1-based), worded as the live rule words it.
fn answered_sendrecv(
    charged: &str,
    offending: usize,
    call: &str,
    cseq: u32,
) -> sip_net_testkit::RfcFinding {
    sip_net_testkit::RfcFinding {
        rule: RULE.into(),
        lane: charged.into(),
        detail: format!(
            "{charged}: Answer direction invalid for the offer's at 1 stream position(s) — \
             m=[0] answer 'sendrecv' invalid for offer 'sendonly' (callId {call}, CSeq {cseq}) \
             — RFC 3264 §6.1 / RFC3264-MUST-023"
        ),
        advisory: false,
        offending: Some(offending),
        charged: Some(charged.into()),
        counterpart: None,
        at_ms: None,
    }
}

/// The callee's finding and the system under test's copy of it.
fn findings() -> Vec<sip_net_testkit::RfcFinding> {
    vec![
        answered_sendrecv(CALLEE, 3, "b@example.invalid", 7),
        answered_sendrecv(SUT, 4, "a@example.invalid", 2),
    ]
}

/// The callee `uas1` (ep1) and the caller `uac1` (ep0), each on its socket.
fn parties() -> (Actors, Stated) {
    let actors = actors(
        &peers(),
        &[&BTreeMap::from([
            ("ep0".to_string(), CALLER.parse().unwrap()),
            ("ep1".to_string(), CALLEE.parse().unwrap()),
        ])],
    );
    let stated = Stated {
        actors: BTreeMap::from([("ep0", "uac1"), ("ep1", "uas1")]),
        cancels: BTreeMap::from([((RULE, "uas1"), STATED)]),
        ..Stated::default()
    };
    (actors, stated)
}

/// The callee's violation is stated, and the system under test relayed the
/// callee's answer unchanged: its copy on the caller's leg is the callee's
/// violation, cancelled by the callee's statement and caused by the callee.
#[test]
fn a_stated_answer_the_system_relays_unchanged_is_the_partys_on_both_legs() {
    let all = findings();
    let (actors, stated) = parties();
    let audit = audited(&all, &all, &hold(ANSWER), &actors, &stated);
    let RunRfcAudit::Audited { findings } = &audit else { panic!("audited") };
    assert_eq!(findings[0].cancelled_by.as_deref(), Some(STATED), "{findings:#?}");
    assert!(!findings[1].gating, "the relayed copy is the callee's: {findings:#?}");
    assert_eq!(findings[1].caused_by.as_deref(), Some("uas1"));
    assert!(findings[1].cancelled_by.as_deref().is_some_and(|by| by.contains(STATED)));
    assert!(audit.passed());
}
