//! Which of a side's requests a failure names: the digest of its body.

use sip_clock::Clock;

use crate::mux::{Dir, Side};
use crate::outcome::wire::tests::{feed, msg};
use crate::outcome::wire::CallWire;

/// An INFO of the caller's carrying `body`, numbered `cseq`.
fn info(cseq: &str, body: &str) -> Vec<u8> {
    let head = msg("INFO sip:b@h SIP/2.0", "c1", cseq, "t1", "");
    let head = String::from_utf8(head).expect("the test INFO is text");
    let head =
        head.replace("Content-Length: 0\r\n", &format!("Content-Length: {}\r\n", body.len()));
    format!("{head}{body}").into_bytes()
}

/// The caller's INFOs `a`, sent twice, and `b` refused 415: the failure
/// names `b`'s body; a bodiless request's failure names none.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_failure_names_its_request_s_body() {
    let ok = |cseq: &str| msg("SIP/2.0 200 OK", "c1", cseq, "t1", "");
    let events = vec![
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c1", "1 INVITE", "t1", "")),
        (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c1", "1 ACK", "t1", "")),
        (Side::Caller, Dir::Out, info("2 INFO", "a")),
        (Side::Caller, Dir::Out, info("2 INFO", "a")),
        (Side::Caller, Dir::In, ok("2 INFO")),
        (Side::Caller, Dir::Out, info("3 INFO", "b")),
        (Side::Caller, Dir::In, msg("SIP/2.0 415 Unsupported", "c1", "3 INFO", "t1", "")),
        (Side::Caller, Dir::Out, msg("UPDATE sip:b@h SIP/2.0", "c1", "4 UPDATE", "t1", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 500 Error", "c1", "4 UPDATE", "t1", "")),
    ];
    let f = feed(&CallWire::new(Clock::test_at(0)), &events);
    let named: Vec<_> = f.failures.iter().map(|w| (w.method.as_str(), w.code, w.body)).collect();
    let b = sip_message::body_digest(b"b");
    assert_eq!(named, [("INFO", Some(415), b), ("UPDATE", Some(500), None)]);
}
