use super::*;

/// One message: `first` line, then the headers every message here carries.
pub(super) fn msg(first: &str, cid: &str, cseq: &str, to_tag: &str, extra: &str) -> Vec<u8> {
    let to = if to_tag.is_empty() { String::new() } else { format!(";tag={to_tag}") };
    format!(
        "{first}\r\nVia: SIP/2.0/UDP 127.0.0.1:6000;branch=z9hG4bK-1\r\nCall-ID: {cid}\r\n\
         From: <sip:a@h>;tag=f1\r\nTo: <sip:b@h>{to}\r\nCSeq: {cseq}\r\n{extra}\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// An 18x carrying a session description.
pub(super) fn early_media(cid: &str) -> Vec<u8> {
    let sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    format!(
        "SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 127.0.0.1:6000;branch=z9hG4bK-1\r\n\
         Call-ID: {cid}\r\nFrom: <sip:a@h>;tag=f1\r\nTo: <sip:b@h>;tag=t1\r\nCSeq: 1 INVITE\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    )
    .into_bytes()
}

/// The SUT every side's endpoint crosses datagrams with.
pub(super) fn sut() -> SocketAddr {
    "192.0.2.9:5060".parse().unwrap()
}

/// The lane of `side`'s endpoint, as the mux names it.
pub(super) fn lane(side: Side<'_>) -> Lane {
    match side {
        Side::Caller => Lane::new("192.0.2.1:5060".parse().unwrap(), Some("alice"), None),
        Side::Leg(role) => Lane::new("192.0.2.2:5070".parse().unwrap(), Some(role), Some(role)),
    }
}

/// The wire's tap, as each side's endpoint crosses datagrams with the SUT.
pub(super) fn side_tap(wire: &CallWire) -> impl Fn(Side<'_>, Dir, &Datagram<'_>) {
    let tap = wire.tap();
    move |side, dir, d| tap(&lane(side), sut(), dir, d)
}

/// Hand `events` to the wire's tap in order; the facts after the last.
pub(super) fn feed(wire: &CallWire, events: &[(Side<'_>, Dir, Vec<u8>)]) -> WireFacts {
    let tap = side_tap(wire);
    for (side, dir, raw) in events {
        tap(*side, *dir, &Datagram::sniff(raw));
    }
    wire.facts()
}

/// The caller's setup facts: its first INVITE, the first provisional past
/// 100 Trying (a hop's own acknowledgement, RFC 3261 §8.2.6.1, says nothing
/// of the setup), early media, the final with the cause key of its Reason and
/// its Retry-After; a retransmitted INVITE and a later provisional change
/// none of them.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn the_setup_facts_are_read_from_the_caller_side() {
    let clock = Clock::test_at(1_000);
    let wire = CallWire::new(clock.clone());
    let tap = side_tap(&wire);
    tap(
        Side::Caller,
        Dir::Out,
        &Datagram::sniff(&msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "", "")),
    );
    tokio::time::advance(std::time::Duration::from_millis(10)).await;
    tap(
        Side::Caller,
        Dir::Out,
        &Datagram::sniff(&msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "", "")),
    );
    tap(
        Side::Caller,
        Dir::In,
        &Datagram::sniff(&msg("SIP/2.0 100 Trying", "c1", "1 INVITE", "", "")),
    );
    tokio::time::advance(std::time::Duration::from_millis(10)).await;
    tap(Side::Caller, Dir::In, &Datagram::sniff(&early_media("c1")));
    tokio::time::advance(std::time::Duration::from_millis(10)).await;
    let busy = msg(
        "SIP/2.0 486 Busy Here",
        "c1",
        "1 INVITE",
        "t1",
        "Reason: Q.850;cause=017;text=\"busy\"\r\n",
    );
    tap(Side::Caller, Dir::In, &Datagram::sniff(&busy));
    tokio::time::advance(std::time::Duration::from_millis(10)).await;
    tap(Side::Caller, Dir::In, &Datagram::sniff(&busy));
    let f = wire.facts();
    assert_eq!(f.call_id.as_deref(), Some("c1"));
    assert_eq!(f.started_at_ms, Some(1_000));
    assert_eq!(f.trying_at_ms, Some(1_010));
    assert_eq!(f.first_provisional_at_ms, Some(1_020));
    assert!(f.early_media);
    assert_eq!((f.setup_ended_at_ms, f.final_code), (Some(1_030), Some(486)));
    assert_eq!(f.final_cause.as_deref(), Some("q.850;cause=17"));
    assert_eq!(f.final_retry_after_s, None);
    assert_eq!(f.answered_at_ms, None);
}

/// A final with a Retry-After keeps its delta-seconds; one without keeps none.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_refusal_keeps_its_retry_after() {
    let wire = CallWire::new(Clock::test_at(0));
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c9", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 100 Trying", "c9", "1 INVITE", "", "")),
            (
                Side::Caller,
                Dir::In,
                msg(
                    "SIP/2.0 503 Service Unavailable",
                    "c9",
                    "1 INVITE",
                    "t1",
                    "Retry-After: 7\r\n",
                ),
            ),
        ],
    );
    assert_eq!((f.final_code, f.final_retry_after_s), (Some(503), Some(7)));
    assert_eq!(f.first_provisional_at_ms, None, "a 100 Trying alone is no provisional");
}

/// An in-dialog request answered non-2xx is a failure with its method and
/// code; a 481 marks the dialog gone; the BYE's final is kept.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn in_dialog_finals_are_failures_and_the_bye_is_kept() {
    let wire = CallWire::new(Clock::test_at(0));
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c2", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c2", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c2", "1 ACK", "t1", "")),
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c2", "2 INVITE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c2", "2 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c2", "3 BYE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c2", "3 BYE", "t1", "")),
        ],
    );
    assert_eq!(f.answered_at_ms, Some(0));
    assert_eq!(
        f.failures,
        vec![WireFailure {
            at_ms: 0,
            method: "INVITE".into(),
            code: Some(481),
            placed: None,
            nth: Some(1)
        }]
    );
    assert!(f.saw_481);
    assert_eq!(f.bye, Some(Some(200)));
}

/// A request a side sends beside its dialogs, on another Call-ID or toward a
/// tag its setup never named, and the 481 it draws, are no facts of the call:
/// no failure, no BYE, no 481 seen.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stray_and_its_481_are_no_facts_of_the_call() {
    let wire = CallWire::new(Clock::test_at(0));
    let callee = Side::Leg("callee");
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c3", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 180 Ringing", "c3", "1 INVITE", "t0", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c3", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c3", "2 BYE", "x1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c3", "2 BYE", "x1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "s3", "1 BYE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "s3", "1 BYE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c3", "3 INFO", "t0", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 481 No Dialog", "c3", "3 INFO", "t0", "")),
            (callee, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b3", "1 INVITE", "", "")),
            (callee, Dir::Out, msg("SIP/2.0 200 OK", "b3", "1 INVITE", "q1", "")),
            (callee, Dir::Out, msg("NOTIFY sip:a@h SIP/2.0", "b3", "2 NOTIFY", "x2", "")),
            (callee, Dir::In, msg("SIP/2.0 481 No Dialog", "b3", "2 NOTIFY", "x2", "")),
        ],
    );
    let info = WireFailure {
        at_ms: 0,
        method: "INFO".into(),
        code: Some(481),
        placed: None,
        nth: Some(1),
    };
    assert_eq!(f.failures, vec![info], "only the request on the early dialog t0 failed");
    assert_eq!(f.bye, None);
    assert!(f.legs[0].failures.is_empty());
}

/// A callee leg opens on its initial INVITE and keeps its first final; its
/// early media and a CANCEL it received are kept.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn each_leg_keeps_its_first_final() {
    let wire = CallWire::new(Clock::test_at(0));
    let f = feed(
        &wire,
        &[
            (
                Side::Leg("primary"),
                Dir::In,
                msg("INVITE sip:p@h SIP/2.0", "b1", "1 INVITE", "", ""),
            ),
            (
                Side::Leg("primary"),
                Dir::Out,
                msg("SIP/2.0 486 Busy Here", "b1", "1 INVITE", "p1", ""),
            ),
            (Side::Leg("primary"), Dir::Out, msg("SIP/2.0 500 Late", "b1", "1 INVITE", "p1", "")),
            (Side::Leg("alt"), Dir::In, msg("INVITE sip:q@h SIP/2.0", "b2", "1 INVITE", "", "")),
            (Side::Leg("alt"), Dir::In, msg("CANCEL sip:q@h SIP/2.0", "b2", "1 CANCEL", "", "")),
            (Side::Leg("alt"), Dir::Out, msg("SIP/2.0 487 Terminated", "b2", "1 INVITE", "q1", "")),
        ],
    );
    assert_eq!(f.legs.len(), 2);
    assert_eq!((f.legs[0].role.as_str(), f.legs[0].final_code), ("primary", Some(486)));
    assert_eq!((f.legs[1].role.as_str(), f.legs[1].final_code), ("alt", Some(487)));
    assert!(f.legs[1].cancelled);
}

/// Each leg keeps the Call-ID of the INVITE that opened it and the first
/// value of each named header that INVITE carried, cut to its bound; a header
/// it lacks is not stated.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn each_leg_keeps_its_call_id_and_the_named_headers() {
    let names: Arc<[String]> = Arc::from(["X-Call-Ref".to_string(), "X-Absent".to_string()]);
    let wire = CallWire::new(Clock::test_at(0)).with_leg_headers(names);
    let long = "r".repeat(LEG_HEADER_VALUE_MAX + 20);
    let extra = "X-Call-Ref: ref-1\r\nX-Call-Ref: ref-2\r\n";
    let f = feed(
        &wire,
        &[
            (Side::Leg("bob"), Dir::In, msg("INVITE sip:p@h SIP/2.0", "b1", "1 INVITE", "", extra)),
            (
                Side::Leg("bob2"),
                Dir::In,
                msg(
                    "INVITE sip:q@h SIP/2.0",
                    "b2",
                    "1 INVITE",
                    "",
                    &format!("X-Call-Ref: {long}\r\n"),
                ),
            ),
        ],
    );
    assert_eq!(f.legs[0].call_id.as_deref(), Some("b1"));
    assert_eq!(f.legs[0].headers, vec![("X-Call-Ref".to_string(), "ref-1".to_string())]);
    assert_eq!(f.legs[1].call_id.as_deref(), Some("b2"));
    assert_eq!(f.legs[1].headers[0].1.len(), LEG_HEADER_VALUE_MAX);
}

/// Once the verdict resolved, the teardown's CANCEL, the 487 it draws and a
/// leg's late final change no setup fact; the BYE is still followed.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn sealed_setup_facts_ignore_the_teardown() {
    let wire = CallWire::new(Clock::test_at(0));
    let tap = side_tap(&wire);
    tap(
        Side::Caller,
        Dir::Out,
        &Datagram::sniff(&msg("INVITE sip:b@h SIP/2.0", "c3", "1 INVITE", "", "")),
    );
    tap(
        Side::Caller,
        Dir::In,
        &Datagram::sniff(&msg("SIP/2.0 100 Trying", "c3", "1 INVITE", "", "")),
    );
    tap(
        Side::Leg("callee"),
        Dir::In,
        &Datagram::sniff(&msg("INVITE sip:q@h SIP/2.0", "b3", "1 INVITE", "", "")),
    );
    wire.seal();
    tap(
        Side::Caller,
        Dir::Out,
        &Datagram::sniff(&msg("CANCEL sip:b@h SIP/2.0", "c3", "1 CANCEL", "", "")),
    );
    tap(
        Side::Caller,
        Dir::In,
        &Datagram::sniff(&msg("SIP/2.0 487 Terminated", "c3", "1 INVITE", "t1", "")),
    );
    tap(
        Side::Leg("callee"),
        Dir::Out,
        &Datagram::sniff(&msg("SIP/2.0 487 Terminated", "b3", "1 INVITE", "q1", "")),
    );
    let f = wire.facts();
    assert!(!f.cancelled, "the teardown's CANCEL is not the caller's");
    assert_eq!((f.final_code, f.setup_ended_at_ms), (None, None));
    assert_eq!(f.legs[0].final_code, None);
}

/// A new initial INVITE on the call's Call-ID (a 407 retry) is the setup
/// again: the retried call answered and torn down reads `answered`.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_challenged_invite_retried_restarts_the_setup() {
    let wire = CallWire::new(Clock::test_at(0));
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c4", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 407 Auth", "c4", "1 INVITE", "p1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c4", "1 ACK", "p1", "")),
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c4", "2 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c4", "2 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("ACK sip:b@h SIP/2.0", "c4", "2 ACK", "t1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c4", "3 BYE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c4", "3 BYE", "t1", "")),
        ],
    );
    let meta = crate::outcome::RecordMeta { run: "r", source: "s", stream: "m", shape: "x" };
    let ok = crate::CallOutcome::Ok { branch: "answered" };
    let r = crate::outcome::build(&meta, &f, &ok, 1, &Default::default()).unwrap();
    assert_eq!((r["ending"].as_str(), r["final_code"].as_u64()), (Some("answered"), Some(200)));
    assert_eq!(r["failures"], serde_json::json!([]));
}

/// A leg keeps what each in-dialog request it received said: a NOTIFY's
/// subscription state and sipfrag once, whatever its retransmissions; an ACK
/// and the leg's opening INVITE are no received request.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_leg_keeps_what_its_in_dialog_requests_said() {
    let frag = "SIP/2.0 503 Service Unavailable\r\n";
    let notify = format!(
        "NOTIFY sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 127.0.0.1:6000;branch=z9hG4bK-9\r\n\
         Call-ID: b1\r\nFrom: <sip:a@h>;tag=f1\r\nTo: <sip:b@h>;tag=q1\r\nCSeq: 2 NOTIFY\r\n\
         Event: refer\r\nSubscription-State: terminated;reason=noresource\r\n\
         Content-Type: message/sipfrag;version=2.0\r\nContent-Length: {}\r\n\r\n{frag}",
        frag.len()
    )
    .into_bytes();
    let wire = CallWire::new(Clock::test_at(5_000));
    let f = feed(
        &wire,
        &[
            (Side::Leg("callee"), Dir::In, msg("INVITE sip:q@h SIP/2.0", "b1", "1 INVITE", "", "")),
            (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b1", "1 INVITE", "q1", "")),
            (Side::Leg("callee"), Dir::In, msg("ACK sip:q@h SIP/2.0", "b1", "1 ACK", "q1", "")),
            (Side::Leg("callee"), Dir::In, notify.clone()),
            (Side::Leg("callee"), Dir::In, notify),
        ],
    );
    let (leg,) = (&f.legs[0],);
    assert_eq!(leg.received.len(), 1);
    let r = &leg.received[0];
    assert_eq!((r.at_ms, r.method.as_str()), (5_000, "NOTIFY"));
    assert_eq!(r.subscription_state.as_deref(), Some("terminated"));
    assert_eq!(r.body, frag.as_bytes());
}

/// A callee leg's own in-dialog request answered non-2xx is a failure of the
/// leg, and one still unanswered when the facts are read is one without a
/// code; one answered 2xx is none.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_leg_s_own_failed_in_dialog_request_is_a_failure_of_the_leg() {
    let wire = CallWire::new(Clock::test_at(9_000));
    let f = feed(
        &wire,
        &[
            (Side::Leg("callee"), Dir::In, msg("INVITE sip:q@h SIP/2.0", "b1", "1 INVITE", "", "")),
            (Side::Leg("callee"), Dir::Out, msg("SIP/2.0 200 OK", "b1", "1 INVITE", "q1", "")),
            (
                Side::Leg("callee"),
                Dir::Out,
                msg("REFER sip:a@h SIP/2.0", "b1", "2001 REFER", "f1", ""),
            ),
            (
                Side::Leg("callee"),
                Dir::Out,
                msg("REFER sip:a@h SIP/2.0", "b1", "2001 REFER", "f1", ""),
            ),
            (
                Side::Leg("callee"),
                Dir::In,
                msg("SIP/2.0 503 Service Unavailable", "b1", "2001 REFER", "f1", ""),
            ),
            (
                Side::Leg("callee"),
                Dir::Out,
                msg("INFO sip:a@h SIP/2.0", "b1", "2002 INFO", "f1", ""),
            ),
            (Side::Leg("callee"), Dir::In, msg("SIP/2.0 200 OK", "b1", "2002 INFO", "f1", "")),
            (
                Side::Leg("callee"),
                Dir::Out,
                msg("INFO sip:a@h SIP/2.0", "b1", "2003 INFO", "f1", ""),
            ),
        ],
    );
    let leg = &f.legs[0];
    assert_eq!(
        leg.failures,
        vec![WireFailure {
            at_ms: 9_000,
            method: "REFER".into(),
            code: Some(503),
            placed: None,
            nth: Some(1)
        }]
    );
    assert_eq!(
        leg.unanswered(),
        vec![WireFailure {
            at_ms: 9_000,
            method: "INFO".into(),
            code: None,
            placed: None,
            nth: Some(2)
        }]
    );
}

/// An in-dialog request other than a BYE still awaiting its final at the seal
/// is judged by its client transaction (RFC 3261 §17.1.2): a final after the
/// seal settles it, a non-2xx one as a failure; a request first sent after the
/// seal, and the BYE, are not followed.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_request_pending_at_the_seal_is_settled_by_its_later_final() {
    let wire = CallWire::new(Clock::test_at(7_000));
    let leg = Side::Leg("callee");
    feed(
        &wire,
        &[
            (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c4", "1 INVITE", "", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c4", "1 INVITE", "t1", "")),
            (Side::Caller, Dir::Out, msg("INFO sip:b@h SIP/2.0", "c4", "2 INFO", "t1", "")),
            (Side::Caller, Dir::Out, msg("UPDATE sip:b@h SIP/2.0", "c4", "3 UPDATE", "t1", "")),
            (Side::Caller, Dir::Out, msg("BYE sip:b@h SIP/2.0", "c4", "4 BYE", "t1", "")),
            (leg, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b4", "1 INVITE", "", "")),
            (leg, Dir::Out, msg("SIP/2.0 200 OK", "b4", "1 INVITE", "q1", "")),
            (leg, Dir::Out, msg("INFO sip:a@h SIP/2.0", "b4", "2001 INFO", "f1", "")),
        ],
    );
    assert!(wire.facts().awaits_finals());
    wire.seal();
    tokio::time::advance(std::time::Duration::from_millis(500)).await;
    let f = feed(
        &wire,
        &[
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c4", "2 INFO", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 491 Pending", "c4", "3 UPDATE", "t1", "")),
            (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c4", "4 BYE", "t1", "")),
            (leg, Dir::In, msg("SIP/2.0 200 OK", "b4", "2001 INFO", "f1", "")),
            (leg, Dir::Out, msg("INFO sip:a@h SIP/2.0", "b4", "2002 INFO", "f1", "")),
        ],
    );
    assert!(!f.awaits_finals(), "every request the seal left pending settled");
    assert_eq!(f.unanswered(), vec![]);
    assert_eq!(
        f.failures,
        vec![WireFailure {
            at_ms: 7_500,
            method: "UPDATE".into(),
            code: Some(491),
            placed: None,
            nth: Some(1)
        }]
    );
    assert_eq!(f.bye, Some(None), "the BYE stays as the seal left it");
    assert!(f.teardown_released);
    assert_eq!(f.legs[0].unanswered(), vec![]);
    assert_eq!(f.legs[0].failures, vec![]);
}

/// Two forked early dialogs number their requests apart (RFC 3261 §12.2.1.1):
/// a PRACK on one and a re-INVITE on the other may share a CSeq number, and
/// each final is the failure of the request its CSeq method names.
#[tokio::test(start_paused = true)]
async fn a_final_is_matched_to_its_request_by_cseq_number_and_method() {
    let wire = CallWire::new(Clock::test_at(1_000));
    let events = [
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c1", "1 INVITE", "t2", "")),
        (Side::Caller, Dir::Out, msg("PRACK sip:b@h SIP/2.0", "c1", "3 PRACK", "t1", "")),
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c1", "3 INVITE", "t2", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 491 Request Pending", "c1", "3 INVITE", "t2", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c1", "3 PRACK", "t1", "")),
    ];
    let facts = feed(&wire, &events);
    let failed: Vec<(&str, Option<u16>)> =
        facts.failures.iter().map(|f| (f.method.as_str(), f.code)).collect();
    assert_eq!(
        failed,
        [("INVITE", Some(491))],
        "the 491 is the re-INVITE's, the PRACK's 200 clean"
    );
    assert!(facts.unanswered().is_empty(), "both requests drew their final");
}

#[tokio::test(start_paused = true)]
async fn sibling_fork_pracks_sharing_a_cseq_are_judged_apart() {
    let wire = CallWire::new(Clock::test_at(1_000));
    let events = [
        (Side::Caller, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c1", "1 INVITE", "t1", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 183 Progress", "c1", "1 INVITE", "t2", "")),
        (Side::Caller, Dir::Out, msg("PRACK sip:b@h SIP/2.0", "c1", "2 PRACK", "t1", "")),
        (Side::Caller, Dir::Out, msg("PRACK sip:b@h SIP/2.0", "c1", "2 PRACK", "t2", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c1", "2 PRACK", "t2", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 481 Call Does Not Exist", "c1", "2 PRACK", "t1", "")),
        (Side::Caller, Dir::In, msg("SIP/2.0 200 OK", "c1", "1 INVITE", "t2", "")),
    ];
    let facts = feed(&wire, &events);
    let failed: Vec<(&str, Option<u16>)> =
        facts.failures.iter().map(|f| (f.method.as_str(), f.code)).collect();
    assert_eq!(failed, [("PRACK", Some(481))], "fork t1's PRACK drew 481");
}
