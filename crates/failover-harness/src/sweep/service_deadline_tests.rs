use super::*;

const PROXY: &str = "127.0.0.1:5080";
const CALLER: &str = "127.0.0.1:5060";
const B1: &str = "127.0.0.1:5091";
const B2: &str = "127.0.0.1:5092";
const BOB: &str = "127.0.0.1:5070";

/// A no-answer deadline: 5 s at the INVITE, which releases the caller.
const NO_ANSWER: ServiceDeadline = ServiceDeadline {
    armed_at: ArmedAt::Dial,
    after: Duration::from_secs(5),
    gives: &[Gives::CallerFinal],
};

const STRUCK_MS: u64 = 6_000;
const TAKEOVER_MS: u64 = 9_000;

/// A message `from` the node at `from`, sent to `to` at `sent_ms`.
fn entry(sent_ms: u64, from: &str, to: &str, raw: String) -> RecordedSipEntry {
    RecordedSipEntry {
        seq: sent_ms,
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
        raw: raw.into_bytes(),
        sent_ms,
        received_ms: None,
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: None,
        to_lane: None,
    }
}

/// A `method` request `from` sent through the proxy at `sent_ms`, CSeq 1.
fn request(
    sent_ms: u64,
    from: &str,
    method: &str,
    call_id: &str,
    to_tag: &str,
) -> RecordedSipEntry {
    let raw = format!(
        "{method} sip:bob@x SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bK-{sent_ms}\r\n\
         From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>{to_tag}\r\nCall-ID: {call_id}\r\n\
         CSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    );
    entry(sent_ms, from, PROXY, raw)
}

/// A `status` response to the INVITE of `call_id`, sent `from` to `to`.
fn response(sent_ms: u64, from: &str, to: &str, status: u16, call_id: &str) -> RecordedSipEntry {
    let raw = format!(
        "SIP/2.0 {status} Answer\r\nVia: SIP/2.0/UDP {to};branch=z9hG4bK-a\r\n\
         From: <sip:alice@x>;tag=a\r\nTo: <sip:bob@x>;tag=b\r\nCall-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    entry(sent_ms, from, to, raw)
}

/// The proxy's 200 to the INVITE of `call_id`, sent to B1 at `sent_ms`,
/// `delivered` or lost with it.
fn answer(sent_ms: u64, call_id: &str, delivered: bool) -> RecordedSipEntry {
    RecordedSipEntry { delivered, ..response(sent_ms, PROXY, B1, 200, call_id) }
}

/// The survivor's final to the caller, at `sent_ms`.
fn caller_final(sent_ms: u64) -> RecordedSipEntry {
    response(sent_ms, B2, PROXY, 480, "leg-1")
}

fn judged_by(deadline: &ServiceDeadline, entries: Vec<RecordedSipEntry>) -> bool {
    let workers = [B1.parse().unwrap(), B2.parse().unwrap()];
    let at = Takeover {
        workers: &workers,
        struck: B1.parse().unwrap(),
        proxy: PROXY.parse().unwrap(),
        caller: CALLER.parse().unwrap(),
        struck_ms: STRUCK_MS,
    };
    fired_in_the_takeover(&CaptureIndex::new(entries), &at, deadline).is_some()
}

fn judged(entries: Vec<RecordedSipEntry>) -> bool {
    judged_by(&NO_ANSWER, entries)
}

/// The caller's INVITE `leg-1`; the primary B1 dials `leg-2` at
/// `dialled_ms`, is killed at [`STRUCK_MS`], and the survivor B2 takes the
/// call over at [`TAKEOVER_MS`], sending the INVITE again.
fn dialled_at(dialled_ms: u64) -> Vec<RecordedSipEntry> {
    vec![
        request(0, CALLER, "INVITE", "leg-1", ""),
        request(dialled_ms, B1, "INVITE", "leg-2", ""),
        request(TAKEOVER_MS, B2, "INFO", "leg-1", ";tag=b"),
        request(TAKEOVER_MS + 1, B2, "INVITE", "leg-2", ""),
    ]
}

/// [`dialled_at`], the survivor releasing the caller when the deadline of
/// `after_ms` fires: when due, or at the takeover when due before it.
fn released_at(dialled_ms: u64, after_ms: u64) -> Vec<RecordedSipEntry> {
    let mut entries = dialled_at(dialled_ms);
    entries.push(caller_final((dialled_ms + after_ms).max(TAKEOVER_MS)));
    entries
}

/// [`released_at`] for [`NO_ANSWER`].
fn released_at_the_deadline(dialled_ms: u64) -> Vec<RecordedSipEntry> {
    released_at(dialled_ms, 5_000)
}

/// Whether a deadline of `after_ms` at an INVITE dialled at `dialled_ms`
/// fired, the survivor releasing the caller at its instant.
fn fired_after(dialled_ms: u64, after_ms: u64) -> bool {
    let deadline = ServiceDeadline { after: Duration::from_millis(after_ms), ..NO_ANSWER };
    judged_by(&deadline, released_at(dialled_ms, after_ms))
}

#[test]
fn a_deadline_from_the_kill_to_the_takeover_plus_t2_fired_in_it() {
    assert!(fired_after(1_000, 5_000), "at the kill");
    assert!(fired_after(3_000, 5_000), "between the kill and the takeover");
    assert!(fired_after(STRUCK_MS, 7_000), "at the takeover plus T2");
}

#[test]
fn a_deadline_outside_that_span_did_not() {
    assert!(!fired_after(999, 5_000), "before the kill: the primary ran it");
    assert!(!fired_after(STRUCK_MS, 7_001), "past the takeover plus T2");
}

#[test]
fn a_deadline_whose_own_message_never_left_fired_nothing() {
    assert!(!judged(dialled_at(3_000)), "no final to the caller");
    let mut entries = dialled_at(3_000);
    entries.push(caller_final(TAKEOVER_MS + 100));
    assert!(!judged(entries), "a final off the deadline's instant");
    let mut entries = dialled_at(3_000);
    entries.push(response(TAKEOVER_MS, B2, PROXY, 180, "leg-1"));
    assert!(!judged(entries), "a message the deadline does not send");
}

#[test]
fn a_message_the_dead_primary_had_sent_is_not_the_deadlines_own() {
    let ringing = ServiceDeadline { gives: &[Gives::CallerRinging], ..NO_ANSWER };
    let mut entries = dialled_at(3_000);
    entries.push(response(TAKEOVER_MS, B2, PROXY, 180, "leg-1"));
    assert!(judged_by(&ringing, entries), "the survivor's first 180");
    let mut entries = dialled_at(3_000);
    entries.insert(2, response(4_000, B1, PROXY, 180, "leg-1"));
    entries.push(response(TAKEOVER_MS, B2, PROXY, 180, "leg-1"));
    assert!(!judged_by(&ringing, entries), "a 180 sent again");
}

#[test]
fn a_report_request_is_the_deadlines_own_when_new() {
    let reported = ServiceDeadline { gives: &[Gives::Request(Method::Notify)], ..NO_ANSWER };
    let cancel = || request(TAKEOVER_MS, B2, "CANCEL", "leg-2", "");
    let mut entries = dialled_at(3_000);
    entries.push(cancel());
    entries.push(request(TAKEOVER_MS, B2, "NOTIFY", "leg-1", ";tag=b"));
    assert!(judged_by(&reported, entries), "the survivor's NOTIFY as it cancels the leg");
    let ringing = || response(3_100, PROXY, B1, 180, "leg-2");
    let mut entries = dialled_at(3_000);
    entries.insert(2, ringing());
    entries.push(request(TAKEOVER_MS, B2, "NOTIFY", "leg-1", ";tag=b"));
    assert!(!judged_by(&reported, entries), "a NOTIFY while the armed leg still rings");
    let mut entries = dialled_at(3_000);
    entries.insert(2, ringing());
    entries.push(cancel());
    entries.push(request(TAKEOVER_MS, B2, "NOTIFY", "leg-1", ";tag=b"));
    assert!(judged_by(&reported, entries), "the NOTIFY as it cancels the ringing leg");
    let mut entries = dialled_at(3_000);
    entries.push(cancel());
    entries.insert(2, request(4_000, B1, "NOTIFY", "leg-1", ";tag=b"));
    entries.push(request(TAKEOVER_MS, B2, "NOTIFY", "leg-1", ";tag=b"));
    assert!(!judged_by(&reported, entries), "the dead primary's NOTIFY sent again");
}

/// [`dialled_at`], the survivor's NOTIFY at the takeover on a leg that never
/// rang, then `after`.
fn reported_unrung(after: Vec<RecordedSipEntry>) -> Vec<RecordedSipEntry> {
    let mut entries = dialled_at(3_000);
    entries.push(request(TAKEOVER_MS, B2, "NOTIFY", "leg-1", ";tag=b"));
    entries.extend(after);
    entries
}

#[test]
fn a_report_on_a_leg_that_never_rang_is_owned_only_once_the_survivor_ends_that_leg() {
    let reported = ServiceDeadline { gives: &[Gives::Request(Method::Notify)], ..NO_ANSWER };
    let rings_late = response(TAKEOVER_MS + 500, PROXY, B2, 180, "leg-2");
    let cancelled =
        reported_unrung(vec![rings_late, request(TAKEOVER_MS + 501, B2, "CANCEL", "leg-2", "")]);
    assert!(judged_by(&reported, cancelled), "the leg CANCELed once it rings");
    let answered = response(TAKEOVER_MS + 500, PROXY, B2, 200, "leg-2");
    let acked = request(TAKEOVER_MS + 501, B2, "ACK", "leg-2", ";tag=b");
    let byed = request(TAKEOVER_MS + 502, B2, "BYE", "leg-2", ";tag=b");
    let ended = reported_unrung(vec![answered.clone(), acked.clone(), byed.clone()]);
    assert!(judged_by(&reported, ended), "its late 2xx ACKed, then the leg BYEd");
    let unended = reported_unrung(vec![answered.clone(), acked]);
    assert!(!judged_by(&reported, unended), "its late 2xx ACKed, the leg left up");
    let unacked = reported_unrung(vec![answered, byed]);
    assert!(!judged_by(&reported, unacked), "a BYE with no ACK of the 2xx");
    assert!(!judged_by(&reported, reported_unrung(Vec::new())), "the leg left up");
}

#[test]
fn a_deadline_fires_at_its_instant() {
    let workers = [B1.parse().unwrap(), B2.parse().unwrap()];
    let at = Takeover {
        workers: &workers,
        struck: B1.parse().unwrap(),
        proxy: PROXY.parse().unwrap(),
        caller: CALLER.parse().unwrap(),
        struck_ms: STRUCK_MS,
    };
    let capture = CaptureIndex::new(released_at_the_deadline(5_000));
    assert_eq!(fired_in_the_takeover(&capture, &at, &NO_ANSWER), Some(10_000), "when due");
    let capture = CaptureIndex::new(released_at_the_deadline(3_000));
    assert_eq!(fired_in_the_takeover(&capture, &at, &NO_ANSWER), Some(TAKEOVER_MS), "at takeover");
}

#[test]
fn only_the_first_send_of_a_request_arms_a_deadline() {
    let mut entries = released_at_the_deadline(999);
    entries.insert(2, request(1_499, B1, "INVITE", "leg-2", ""));
    assert!(!judged(entries), "a retransmission arms nothing");
}

#[test]
fn a_request_the_survivor_sends_first_at_the_takeover_was_armed_before_the_strike() {
    let connect = ServiceDeadline { after: Duration::from_secs(2), ..NO_ANSWER };
    let owed = || {
        vec![
            request(0, CALLER, "INVITE", "leg-1", ""),
            request(TAKEOVER_MS, B2, "INVITE", "leg-2", ""),
            caller_final(TAKEOVER_MS),
        ]
    };
    assert!(judged_by(&connect, owed()), "due by the takeover: fires at it");
    let mut unknown = owed();
    unknown[2] = caller_final(STRUCK_MS + 5_000);
    assert!(!judged(unknown), "the strike plus 5 s is past the takeover: when armed is unknown");
    let mut later = owed();
    later[1] = request(TAKEOVER_MS + 500, B2, "INVITE", "leg-2", "");
    assert!(!judged_by(&connect, later), "a request sent after the takeover is the survivor's");
}

#[test]
fn an_in_dialog_deadline_is_armed_at_its_request() {
    let info = ServiceDeadline { armed_at: ArmedAt::InDialog(Method::Info), ..NO_ANSWER };
    let entries = vec![
        request(0, CALLER, "INVITE", "leg-1", ""),
        request(3_000, B1, "INFO", "leg-2", ";tag=m"),
        request(TAKEOVER_MS, B2, "BYE", "leg-1", ";tag=b"),
        caller_final(TAKEOVER_MS),
    ];
    assert!(judged_by(&info, entries.clone()), "the INFO's deadline");
    assert!(!judged(entries), "no INVITE starting a dialog");
}

/// A 2 s deadline on the answer to a re-INVITE of the caller, reported by a
/// NOTIFY as the survivor ends another leg.
const REALIGN: ServiceDeadline = ServiceDeadline {
    armed_at: ArmedAt::CallerReInvite,
    after: Duration::from_secs(2),
    gives: &[Gives::Request(Method::Notify)],
};

/// The re-INVITE of the caller's dialog, sent by `from` at `sent_ms`.
fn reinvite(sent_ms: u64, from: &str) -> RecordedSipEntry {
    request(sent_ms, from, "INVITE", "leg-1", ";tag=b")
}

/// The primary's re-INVITE of the caller at `reinvited_ms`, when it left,
/// the survivor's at the takeover, then `after`.
fn realigned(reinvited_ms: Option<u64>, after: Vec<RecordedSipEntry>) -> Vec<RecordedSipEntry> {
    let mut entries = dialled_at(1_000);
    entries.truncate(2);
    entries.extend(reinvited_ms.map(|at| reinvite(at, B1)));
    entries.push(reinvite(TAKEOVER_MS, B2));
    entries.extend(after);
    entries
}

/// The survivor's BYE of `call_id` at the takeover.
fn ends(call_id: &str) -> RecordedSipEntry {
    request(TAKEOVER_MS, B2, "BYE", call_id, ";tag=b")
}

/// The survivor's NOTIFY on `leg-3` just after the takeover.
fn reports() -> RecordedSipEntry {
    request(TAKEOVER_MS + 2, B2, "NOTIFY", "leg-3", ";tag=c")
}

#[test]
fn a_reinvite_deadline_is_reported_as_another_leg_ends() {
    let given_up = || vec![ends("leg-2"), reports()];
    assert!(judged_by(&REALIGN, realigned(Some(5_990), given_up())), "sent before the kill");
    assert!(judged_by(&REALIGN, realigned(None, given_up())), "first sent at the takeover");
    assert!(!judged_by(&REALIGN, realigned(Some(3_000), given_up())), "due before the kill");
}

#[test]
fn a_dialled_invite_and_a_reinvite_arm_each_its_own_deadline() {
    let dial = ServiceDeadline { armed_at: ArmedAt::Dial, ..REALIGN };
    let released =
        vec![request(TAKEOVER_MS + 1, B2, "ACK", "leg-1", ";tag=b"), ends("leg-1"), reports()];
    assert!(!judged_by(&dial, realigned(Some(5_990), released)), "a re-INVITE dials no leg");
    let mut dialled =
        vec![request(0, CALLER, "INVITE", "leg-1", ""), request(5_990, B1, "INVITE", "leg-1", "")];
    dialled.extend([ends("leg-2"), reports()]);
    assert!(!judged_by(&REALIGN, dialled), "a dialled INVITE is no re-INVITE");
    let transferee = vec![
        request(0, CALLER, "INVITE", "leg-1", ""),
        request(5_990, B1, "INVITE", "leg-2", ";tag=c"),
        ends("leg-4"),
        reports(),
    ];
    assert!(!judged_by(&REALIGN, transferee), "a re-INVITE of a leg not the caller's");
}

#[test]
fn a_report_with_no_other_leg_ended_is_not_the_reinvite_deadlines_own() {
    let judged = |after| judged_by(&REALIGN, realigned(Some(5_990), after));
    assert!(!judged(vec![reports()]), "no leg ended");
    assert!(!judged(vec![ends("leg-3"), reports()]), "the reported leg released: a success");
    assert!(!judged(vec![ends("leg-1"), reports()]), "the re-INVITEd leg ended");
    let on_the_caller = request(TAKEOVER_MS + 2, B2, "NOTIFY", "leg-1", ";tag=b");
    assert!(!judged(vec![ends("leg-3"), on_the_caller]), "a request to the caller: no report");
    let all = vec![ends("leg-1"), ends("leg-2"), ends("leg-3"), reports()];
    assert!(!judged(all), "every leg ended");
    assert!(!judged(vec![ends("leg-1"), ends("leg-2"), reports()]), "the caller dropped too");
    assert!(!judged(vec![ends("leg-2"), ends("leg-3"), reports()]), "the reported leg too");
    let late = request(TAKEOVER_MS + 500, B2, "BYE", "leg-2", ";tag=b");
    assert!(!judged(vec![reports(), late]), "a leg ended off the deadline's instant");
}

#[test]
fn a_realign_done_at_the_takeover_whose_caller_is_released_later_expired_nothing() {
    let done = vec![
        response(TAKEOVER_MS + 1, PROXY, B2, 200, "leg-1"),
        request(TAKEOVER_MS + 2, B2, "ACK", "leg-1", ";tag=b"),
        reports(),
        ends("leg-3"),
        request(TAKEOVER_MS + 3_000, B2, "BYE", "leg-1", ";tag=b"),
    ];
    assert!(!judged_by(&REALIGN, realigned(Some(5_990), done)));
}

#[test]
fn a_reinvite_the_survivor_took_the_final_of_did_not_expire() {
    let after_the_final = |status| {
        let final_answer = response(TAKEOVER_MS + 2, PROXY, B2, status, "leg-1");
        let bye = request(TAKEOVER_MS + 4, B2, "BYE", "leg-2", ";tag=b");
        let notify = request(TAKEOVER_MS + 6, B2, "NOTIFY", "leg-3", ";tag=c");
        judged_by(&REALIGN, realigned(None, vec![final_answer, bye, notify]))
    };
    assert!(!after_the_final(488), "refused");
    assert!(!after_the_final(200), "accepted");
    let crossing =
        vec![ends("leg-2"), reports(), response(TAKEOVER_MS + 3, PROXY, B2, 200, "leg-1")];
    assert!(judged_by(&REALIGN, realigned(None, crossing)), "answered once given up on");
}

#[test]
fn a_reinvite_answered_before_the_kill_never_expired() {
    let mut entries = realigned(Some(5_000), vec![ends("leg-2"), reports()]);
    entries.insert(3, answer(5_100, "leg-1", true));
    entries.insert(4, request(5_101, B1, "ACK", "leg-1", ";tag=b"));
    assert!(!judged_by(&REALIGN, entries));
}

#[test]
fn a_deadline_its_answer_was_taken_before_never_expired() {
    let mut entries = released_at_the_deadline(3_000);
    entries.insert(2, answer(5_000, "leg-2", true));
    entries.insert(3, request(5_001, B1, "ACK", "leg-2", ";tag=b"));
    assert!(!judged(entries), "answered and acknowledged before the kill");
}

#[test]
fn an_answer_the_worker_died_with_ended_nothing() {
    let mut entries = released_at_the_deadline(3_000);
    entries.insert(2, answer(5_000, "leg-2", true));
    assert!(judged(entries), "delivered, its turn never left");
    let mut entries = released_at_the_deadline(3_000);
    entries.insert(2, answer(5_000, "leg-2", false));
    entries.insert(3, request(5_001, B1, "INFO", "leg-1", ";tag=b"));
    assert!(judged(entries), "lost in transit");
}

#[test]
fn only_an_unannounced_kill_lets_a_deadline_expire() {
    assert!(may_expire_in(Incident::PrimaryKilledUnannounced));
    for announced in [Incident::PrimaryKilled, Incident::PrimaryRebooted, Incident::BackupKilled] {
        assert!(!may_expire_in(announced), "{announced:?}");
    }
}

#[test]
fn no_takeover_no_expiry() {
    let entries =
        vec![request(0, CALLER, "INVITE", "leg-1", ""), request(3_000, B1, "INVITE", "leg-2", "")];
    assert!(!judged(entries));
}

#[test]
fn a_callee_s_invite_arms_nothing() {
    let entries = vec![
        request(0, CALLER, "INVITE", "leg-1", ""),
        request(3_000, BOB, "INVITE", "leg-3", ""),
        request(TAKEOVER_MS, B2, "INFO", "leg-1", ";tag=b"),
        caller_final(TAKEOVER_MS),
    ];
    assert!(!judged(entries));
}
