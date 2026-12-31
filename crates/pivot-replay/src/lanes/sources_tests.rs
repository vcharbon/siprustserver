use std::collections::{BTreeMap, BTreeSet};

use pivot_schema::bundle::VerdictStatus;

use super::*;

const CALLER_SIDE: &str = "192.0.2.10:5060";
const CALLED_SIDE: &str = "192.0.2.20:5060";
const ALICE: &str = "198.51.100.1:40001";
const BOB: &str = "198.51.100.2:40002";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn sides() -> Sides {
    Sides {
        caller: addr(CALLER_SIDE),
        called: addr(CALLED_SIDE),
        called_endpoints: BTreeSet::from(["bob".to_string()]),
    }
}

fn addrs() -> BTreeMap<String, SocketAddr> {
    BTreeMap::from([("alice".to_string(), addr(ALICE)), ("bob".to_string(), addr(BOB))])
}

/// `raw` arriving at `to` from `from`, a sender outside the recorded binds
/// where `external`.
fn arrival(from: &str, to: &str, raw: &str, external: bool) -> RecordedSipEntry {
    RecordedSipEntry {
        from: addr(from),
        to: addr(to),
        raw: raw.as_bytes().to_vec(),
        sent_ms: 0,
        received_ms: Some(0),
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: (!external).then(|| from.to_string()),
        to_lane: Some(to.to_string()),
        seq: 0,
    }
}

const BYE: &str = "BYE sip:alice@198.51.100.1:40001 SIP/2.0\r\nCSeq: 2 BYE\r\n\r\n";
const INVITE: &str = "INVITE sip:bob@198.51.100.2:40002 SIP/2.0\r\nCSeq: 1 INVITE\r\n\r\n";
const OK: &str = "SIP/2.0 200 OK\r\nCSeq: 1 INVITE\r\n\r\n";

/// The verdict of `entries`, each one the run recorded.
fn checked(entries: &[RecordedSipEntry]) -> RunVerdict {
    let recorded = entries.iter().map(|e| &e.raw[..]).collect();
    checked_recording(entries, &recorded)
}

fn checked_recording(entries: &[RecordedSipEntry], recorded: &BTreeSet<&[u8]>) -> RunVerdict {
    let mut verdict = RunVerdict::ok("c", "hosted");
    record(&sides(), &addrs(), entries, recorded, &BTreeSet::new(), &mut verdict);
    verdict
}

/// A recording holding `messages`, each `(ladder key, dir, wire)`.
fn recording(messages: &[(&str, Dir, &str)]) -> pivot_interpreter::Recording {
    let recording =
        pivot_interpreter::Recording::new(std::sync::Arc::new(sip_message::CustomParser::built()));
    for (key, dir, wire) in messages {
        recording.push(key, *dir, 0, *wire, None, None);
    }
    recording
}

const OPTIONS: &str =
    "OPTIONS sip:bob@198.51.100.2:40002 SIP/2.0\r\nCall-ID: fresh\r\nCSeq: 1 OPTIONS\r\n\r\n";

#[test]
fn every_arrival_the_run_recorded_is_judged_whatever_its_ladder() {
    let ladders = recording(&[
        ("B", Dir::In, INVITE),
        ("uas1", Dir::In, OPTIONS),
        ("unattributed", Dir::In, BYE),
        ("B", Dir::Out, OK),
    ])
    .legs();
    let expected: BTreeSet<&[u8]> = [INVITE, OPTIONS, BYE].into_iter().map(str::as_bytes).collect();
    assert_eq!(arrivals(&ladders), expected);
}

/// A request the system sends a called endpoint from the caller side, with a
/// Call-ID no leg holds, answered by that endpoint's background policy: the
/// run records it under the policy's actor, `uas1`, which is no leg.
#[test]
fn a_policy_answered_request_from_the_wrong_side_fails_the_cell() {
    let ladders = recording(&[("uas1", Dir::In, OPTIONS)]).legs();
    let recorded = arrivals(&ladders);
    let verdict = checked_recording(&[arrival(CALLER_SIDE, BOB, OPTIONS, true)], &recorded);
    assert_eq!(verdict.status, VerdictStatus::Failed, "{:?}", verdict.failures);
}

#[test]
fn a_request_from_the_sides_address_on_another_port_fails_the_cell() {
    let verdict = checked(&[arrival("192.0.2.20:5062", BOB, INVITE, true)]);
    assert!(
        matches!(&verdict.failures[..], [Failure::CheckFailed { expected, observed, .. }]
            if expected == CALLED_SIDE && observed == "INVITE to bob from 192.0.2.20:5062"),
        "{:?}",
        verdict.failures
    );
}

#[test]
fn a_request_the_run_never_took_is_not_judged() {
    let after_settle = arrival(CALLER_SIDE, BOB, INVITE, true);
    let verdict = checked_recording(&[after_settle], &BTreeSet::new());
    assert_eq!(verdict.status, VerdictStatus::Ok, "{:?}", verdict.failures);
}

#[test]
fn requests_from_each_sides_own_address_leave_the_verdict_green() {
    let verdict =
        checked(&[arrival(CALLED_SIDE, BOB, INVITE, true), arrival(CALLER_SIDE, ALICE, BYE, true)]);
    assert_eq!(verdict.status, VerdictStatus::Ok, "{:?}", verdict.failures);
}

#[test]
fn a_request_to_a_called_endpoint_from_the_caller_side_fails_at_the_called_side() {
    let verdict =
        checked(&[arrival(CALLER_SIDE, BOB, INVITE, true), arrival(CALLER_SIDE, ALICE, BYE, true)]);
    assert_eq!(verdict.status, VerdictStatus::Failed);
    assert!(
        matches!(&verdict.failures[..], [Failure::CheckFailed { site, expected, observed, .. }]
            if site == SITE && expected == CALLED_SIDE
                && observed == &format!("INVITE to bob from {CALLER_SIDE}")),
        "{:?}",
        verdict.failures
    );
}

#[test]
fn a_request_to_a_caller_endpoint_from_the_called_side_fails_at_the_caller_side() {
    let verdict = checked(&[arrival(CALLED_SIDE, ALICE, BYE, true)]);
    assert!(
        matches!(&verdict.failures[..], [Failure::CheckFailed { expected, .. }] if expected == CALLER_SIDE),
        "{:?}",
        verdict.failures
    );
}

#[test]
fn a_response_and_a_datagram_between_recorded_binds_are_not_judged() {
    let verdict =
        checked(&[arrival(CALLER_SIDE, BOB, OK, true), arrival(ALICE, BOB, INVITE, false)]);
    assert_eq!(verdict.status, VerdictStatus::Ok, "{:?}", verdict.failures);
}

/// A simulated fabric records every datagram between its own binds, the
/// system's included: a request from the system is judged by its source, not
/// by whether its sender is a bind of the recording.
#[test]
fn a_request_the_system_sent_from_a_bind_of_the_recording_is_judged() {
    let verdict = checked(&[arrival(CALLER_SIDE, BOB, INVITE, false)]);
    assert!(
        matches!(&verdict.failures[..], [Failure::CheckFailed { site, expected, .. }]
            if site == SITE && expected == CALLED_SIDE),
        "{:?}",
        verdict.failures
    );
}
