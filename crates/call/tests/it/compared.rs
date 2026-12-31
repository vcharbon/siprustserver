//! The compared fields of a call record and the closed exempt list
//! (`call::helpers::compared`, ADR-0055 §7): a write that changes only exempt
//! fields leaves the record's state as it was, and a meeting of two copies
//! merges the exempt fields of the other into the container.

use crate::common;
use call::helpers::{merge_exempt, same_state, with_later_answer_deadlines};
use call::model::{
    Call, CdrEvent, CdrEventType, DialogState, DialogUsage, EarlierAck, EndingBy, HostPort,
    MessageDirection, MessageEntry, ReAckedCopy, Repeated, RequestRecord, RetainedEmission,
    SentRequest, TimerEntry, TimerKey, TimerType,
};

/// The representative call.
fn call() -> Call {
    common::representative_call()
}

/// A keepalive OPTIONS this stack sent on the caller's dialog at `cseq`.
fn keepalive(cseq: i64) -> RequestRecord {
    let sent = SentRequest {
        branch: format!("z9hG4bK-ka-{cseq}"),
        image: b"OPTIONS".to_vec(),
        destination: HostPort { host: "192.0.2.10".into(), port: 5060 },
    };
    RequestRecord {
        author: Some(call::KEEPALIVE_AUTHOR.into()),
        ..RequestRecord::own("OPTIONS", cseq, sent, 32_000, DialogUsage::Session)
    }
}

/// An OPTIONS a service rule `author` sent on its own is the service's
/// request, compared like any other: only the keepalive's is exempt.
#[test]
fn a_service_s_own_options_is_compared() {
    let before = call();
    let mut after = before.clone();
    let d = after.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    d.our_cseq += 1;
    let mut probe = keepalive(d.our_cseq);
    probe.author = Some("service-probe".into());
    d.requests.push(probe);
    assert!(!same_state(&before, &after));
}

fn entry(seq: u32) -> MessageEntry {
    MessageEntry {
        seq,
        at_ms: i64::from(seq),
        direction: MessageDirection::Received,
        method: "OPTIONS".into(),
        cseq: seq,
        code: None,
        to_tag: None,
        from_tag: None,
        decision_ordinal: 0,
        headers: Vec::new(),
        turn: seq,
    }
}

fn bye_event(leg: &str) -> CdrEvent {
    CdrEvent {
        event_type: CdrEventType::Bye,
        timestamp: 9,
        leg_id: leg.into(),
        status_code: None,
        reason: None,
        decision_ordinal: 0,
    }
}

/// A keepalive round leaves the record's state as it was: its request
/// record, the CSeq it took, the keepalive re-armed, the ring entries and
/// the counters are all exempt.
#[test]
fn a_keepalive_round_changes_no_compared_field() {
    let before = call();
    let mut after = before.clone();
    let d = after.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    d.our_cseq += 1;
    d.requests.push(keepalive(d.our_cseq));
    after.timers.push(TimerEntry {
        key: TimerKey::call(TimerType::Keepalive),
        generation: 9,
        fire_at: 300_000,
    });
    after.timer_generation = 9;
    after.a_leg.messages.entries.push(entry(7));
    after.message_seq = 7;
    after.message_turn += 1;
    after.message_count = Some(3);
    after.event_count = Some(5);
    after.cdr_events.push(bye_event("a"));
    after.trace_id = Some("trace".into());
    assert!(same_state(&before, &after));
}

/// A request record other than a keepalive, or a dialog's state, is
/// compared.
#[test]
fn a_relay_or_a_dialog_state_is_compared() {
    let before = call();
    let mut relayed = before.clone();
    let d = relayed.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    d.requests.push(RequestRecord::relayed("INFO", 8006, 3));
    assert!(!same_state(&before, &relayed), "a relay");
    let mut ending = before.clone();
    let d = ending.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    d.state = DialogState::Ending(EndingBy::Bye);
    assert!(!same_state(&before, &ending), "a dialog ending");
}

/// A leg's home is compared: two copies differing only in the home of one
/// leg, set on one side or named apart, are not the same state.
#[test]
fn a_legs_home_is_compared() {
    let before = call();
    let mut homed = before.clone();
    homed.b_legs[0].home = Some("north".into());
    assert!(!same_state(&before, &homed), "a home set");
    let mut moved = homed.clone();
    moved.b_legs[0].home = Some("south".into());
    assert!(!same_state(&homed, &moved), "another home");
}

/// The relay interfaces a route states are compared: two copies differing
/// only in them, stated on one side or naming another interface, are not the
/// same state.
#[test]
fn a_routes_relay_interfaces_are_compared() {
    let before = call();
    let mut stated = before.clone();
    let interfaces = call::features::MediaInterfaces { caller: Some("inner".into()), callee: None };
    stated.features.as_mut().expect("features").media_interfaces = Some(interfaces);
    assert!(!same_state(&before, &stated), "interfaces stated");
    let mut other = stated.clone();
    let features = other.features.as_mut().expect("features");
    features.media_interfaces.as_mut().expect("stated").callee = Some("outer".into());
    assert!(!same_state(&stated, &other), "another interface");
}

/// A leg's session descriptions are compared: its dialog's session state and
/// its facts across dialogs.
#[test]
fn a_legs_session_state_and_facts_are_compared() {
    let before = call();
    let mut stated = before.clone();
    stated.a_leg.sdp_session.sent_origin = Some("bob 202 9 IN IP4 203.0.113.42".into());
    assert!(!same_state(&before, &stated), "the dialog's session state");
    let mut opened = before.clone();
    opened.a_leg.sdp_facts.exchanges_opened += 1;
    assert!(!same_state(&before, &opened), "the leg's facts");
}

/// A retired dialog's records are compared as a live dialog's: its keepalive
/// is exempt, any other record compared.
#[test]
fn a_retired_dialogs_records_are_compared_as_a_live_dialogs() {
    let mut before = call();
    before.a_leg.dialogs.confirmed_mut().expect("the answered dialog").state = DialogState::Retired;
    let mut probed = before.clone();
    let d = probed.a_leg.dialogs.iter_mut().find(|d| d.is_retired()).expect("retired");
    d.our_cseq += 1;
    d.requests.push(keepalive(d.our_cseq));
    assert!(same_state(&before, &probed), "its keepalive");
    let mut relayed = before.clone();
    let d = relayed.a_leg.dialogs.iter_mut().find(|d| d.is_retired()).expect("retired");
    d.requests.push(RequestRecord::relayed("INFO", 8006, 3));
    assert!(!same_state(&before, &relayed), "a relay");
}

/// A rung a quiet turn moves is exempt; the 2xx it repeats is compared.
#[test]
fn a_ladder_rung_is_exempt_and_its_emission_compared() {
    let before = call();
    let mut rung = before.clone();
    let d = rung.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    let answered = call::helpers::answered_2xx_mut(d).expect("the 2xx awaiting its ACK");
    assert!(answered.emission.advance(None).is_some(), "a rung left");
    assert!(same_state(&before, &rung), "the rung");
    let mut acked = before.clone();
    let d = acked.a_leg.dialogs.confirmed_mut().expect("the answered dialog");
    d.answered_invite = None;
    assert!(!same_state(&before, &acked), "the 2xx discharged");
}

/// The answer deadline at `fire_at` of the service HTTP request `id`.
fn answer_deadline(id: &str, fire_at: i64) -> TimerEntry {
    let answer = TimerType::ServiceHttpAnswer { correlation_id: id.into() };
    TimerEntry { key: TimerKey::call(answer), generation: fire_at as u64, fire_at }
}

/// Sending a service's HTTP request again moves its answer deadline alone, in
/// the ledger's order too, and leaves the state as it was; a deadline of the
/// setup is compared.
#[test]
fn an_http_answer_deadline_is_exempt() {
    let mut before = call();
    let setup = TimerEntry {
        key: TimerKey::call(TimerType::GlobalDuration),
        generation: 1,
        fire_at: 90_000,
    };
    before.timers = vec![answer_deadline("a", 4_000), setup.clone()];
    let mut sent_again = before.clone();
    sent_again.timers = vec![setup.clone(), answer_deadline("a", 9_000)];
    assert!(same_state(&before, &sent_again));
    sent_again.timers[0].fire_at += 1;
    assert!(!same_state(&before, &sent_again));
}

/// A copy taken over the live one keeps the live copy's later deadline of a
/// request both await; one the taken copy no longer awaits stays gone.
#[test]
fn a_taken_copy_keeps_the_later_answer_deadline() {
    let mut taken = call();
    taken.timers = vec![answer_deadline("a", 4_000), answer_deadline("b", 9_000)];
    let mut live = call();
    live.timers =
        vec![answer_deadline("a", 9_000), answer_deadline("b", 4_000), answer_deadline("c", 9_000)];
    let kept = with_later_answer_deadlines(taken, &live).timers;
    assert_eq!(kept, [answer_deadline("a", 9_000), answer_deadline("b", 9_000)]);
}

/// The copies of a taken 2xx counted on the INVITE's record are exempt, and a
/// merge keeps the higher count of the INVITE both copies hold: a copy that
/// counted more copies of the 2xx keeps its count.
#[test]
fn a_2xx_copy_count_is_exempt_and_merges_to_the_higher() {
    let copies = |call: &mut Call, n: u32| {
        let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
        call::helpers::sent_exchange_mut(d).expect("the INVITE's exchange").copies_received = n;
    };
    let read = |call: &Call| {
        let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
        call::helpers::sent_exchange(d).expect("the INVITE's exchange").copies_received
    };
    let before = call();
    let mut counted = before.clone();
    copies(&mut counted, 4);
    assert!(same_state(&before, &counted), "the count");

    let mut container = call();
    copies(&mut container, 2);
    let mut other = call();
    copies(&mut other, 7);
    assert_eq!(read(&merge_exempt(container.clone(), &other)), 7, "the other's higher count");
    assert_eq!(read(&merge_exempt(other.clone(), &container)), 7, "the container's own");

    let d = other.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
    d.sent_invite.as_mut().expect("the INVITE's record").outbound_cseq += 1;
    assert_eq!(
        read(&merge_exempt(container, &other)),
        2,
        "another INVITE's count is not this one's"
    );
}

/// What a call took in its window is exempt, and a merge keeps the higher of
/// the two copies' own: the copy of a node that served it last goes on from
/// what each counted.
#[test]
fn a_merge_keeps_the_higher_count_of_the_window() {
    let counted = |messages, events| {
        let mut c = call();
        (c.message_count, c.event_count) = (messages, events);
        c
    };
    let (behind, ahead) = (counted(Some(4), Some(90)), counted(Some(6), Some(30)));
    assert!(same_state(&behind, &ahead));
    let merged = merge_exempt(behind.clone(), &ahead);
    assert_eq!((merged.message_count, merged.event_count), (Some(6), Some(90)));
    let merged = merge_exempt(counted(None, None), &behind);
    assert_eq!((merged.message_count, merged.event_count), (Some(4), Some(90)));
}

/// The last re-ACKed copy of a taken 2xx is exempt, and a merge keeps the
/// later of the two copies' own: a copy that re-ACKed later keeps its instant.
#[test]
fn a_re_acked_copy_is_exempt_and_merges_to_the_later() {
    let re_acked = |call: &mut Call, copy: u32, at_ms: i64| {
        let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
        let x = call::helpers::sent_exchange_mut(d).expect("the INVITE's exchange");
        x.re_acked_copy = Some(ReAckedCopy { copy, at_ms });
    };
    let read = |call: &Call| {
        let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
        call::helpers::sent_exchange(d).expect("the INVITE's exchange").re_acked_copy
    };
    let before = call();
    let mut acked = before.clone();
    re_acked(&mut acked, 3, 1_500);
    assert!(same_state(&before, &acked), "the re-ACKed copy");

    let mut container = call();
    re_acked(&mut container, 11, 39_000);
    let mut other = call();
    re_acked(&mut other, 9, 31_000);
    let later = Some(ReAckedCopy { copy: 11, at_ms: 39_000 });
    assert_eq!(read(&merge_exempt(container.clone(), &other)), later, "the container's later");
    assert_eq!(read(&merge_exempt(other.clone(), &container)), later, "the other's later");
    assert_eq!(read(&merge_exempt(before.clone(), &other)), read(&other), "one copy's only");

    let mut late_low = call();
    re_acked(&mut late_low, 3, 40_000);
    let mut early_high = call();
    re_acked(&mut early_high, 11, 39_000);
    let latest = Some(ReAckedCopy { copy: 3, at_ms: 40_000 });
    assert_eq!(read(&merge_exempt(late_low.clone(), &early_high)), latest, "the later arrival");
    assert_eq!(read(&merge_exempt(early_high, &late_low)), latest, "over the higher copy");
}

/// The ACK of the 2xx to the INVITE numbered `invite_cseq`, kept as an
/// earlier ACK with `copies` of that 2xx counted, the last re-ACKed at
/// `at_ms`.
fn earlier_ack(invite_cseq: i64, copies: u32, at_ms: i64) -> EarlierAck {
    EarlierAck {
        ack: RetainedEmission::on_trigger(
            format!("ACK sip:bob@192.0.2.20 SIP/2.0\r\nCSeq: {invite_cseq} ACK\r\n\r\n")
                .into_bytes(),
            ("192.0.2.20".into(), 5060),
            Repeated::request("ACK"),
        ),
        invite_cseq,
        ack_branch: format!("z9hG4bKack-{invite_cseq}"),
        copies_received: copies,
        re_acked_copy: Some(ReAckedCopy { copy: copies, at_ms }),
    }
}

/// The earlier ACKs `call`'s b-leg confirmed dialog keeps on its last INVITE.
fn earlier_acks_mut(call: &mut Call) -> &mut Vec<EarlierAck> {
    let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
    &mut call::helpers::sent_exchange_mut(d).expect("the INVITE's exchange").earlier_acks
}

/// The count and last re-ACKed copy of the 2xx to the INVITE numbered `cseq`
/// as `call`'s b-leg confirmed dialog keeps them among its earlier ACKs.
fn earlier_count(call: &Call, cseq: i64) -> Option<(u32, Option<ReAckedCopy>)> {
    let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
    let x = call::helpers::sent_exchange(d).expect("the INVITE's exchange");
    call::helpers::earlier_ack(x, cseq).map(|a| (a.copies_received, a.re_acked_copy))
}

/// The copies of a 2xx to an INVITE before the one a dialog last sent,
/// counted on the earlier ACK that INVITE keeps, are exempt as that INVITE's
/// own are, and a merge keeps the higher count and the later re-ACKed copy;
/// the ACK itself and its branch are compared.
#[test]
fn the_count_on_an_earlier_ack_is_exempt_and_merges_to_the_higher() {
    let with_earlier = |copies: u32, at_ms: i64| {
        let mut call = call();
        let cseq = call.b_legs[0].dialogs.confirmed().and_then(|d| d.sent_invite.as_ref());
        let cseq = cseq.expect("the INVITE's record").outbound_cseq;
        *earlier_acks_mut(&mut call) =
            vec![earlier_ack(cseq - 1, 0, 0), earlier_ack(cseq - 2, copies, at_ms)];
        (call, cseq - 2)
    };
    let (before, oldest) = with_earlier(0, 0);
    let (counted, _) = with_earlier(4, 1_500);
    assert!(same_state(&before, &counted), "the count on an earlier ACK");
    let mut dropped = before.clone();
    earlier_acks_mut(&mut dropped).pop();
    assert!(!same_state(&before, &dropped), "an earlier ACK kept");
    let mut rebranched = before.clone();
    earlier_acks_mut(&mut rebranched)[1].ack_branch.push_str("-other");
    assert!(!same_state(&before, &rebranched), "an earlier ACK's branch");

    let (container, _) = with_earlier(2, 1_000);
    let (other, _) = with_earlier(7, 9_000);
    let higher = Some((7, Some(ReAckedCopy { copy: 7, at_ms: 9_000 })));
    assert_eq!(
        earlier_count(&merge_exempt(container, &other), oldest),
        higher,
        "the other's higher"
    );
}

/// A copy that sent the dialog's next INVITE counts the 2xx before it on the
/// earlier ACK it keeps; a copy still on that earlier INVITE counts the same
/// 2xx on its own exchange. A merge keeps the higher count of that one 2xx
/// and its later re-ACKed copy, whichever of the two is the container.
#[test]
fn the_count_on_an_earlier_ack_merges_with_the_count_on_the_invite_it_left() {
    let earlier = |copies: u32, at_ms: i64| {
        let mut call = call();
        let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
        let x = call::helpers::sent_exchange_mut(d).expect("the INVITE's exchange");
        x.copies_received = copies;
        x.re_acked_copy = Some(ReAckedCopy { copy: copies, at_ms });
        call
    };
    let invite_cseq = |call: &Call| {
        let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
        d.sent_invite.as_ref().expect("the INVITE's record").outbound_cseq
    };
    let cseq = invite_cseq(&call());
    let next = |copies: u32, at_ms: i64| {
        let mut call = call();
        let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
        let record = d.sent_invite.as_mut().expect("the INVITE's record");
        record.outbound_cseq += 1;
        let x = record.invite.as_mut().expect("the INVITE's exchange");
        x.copies_received = 0;
        x.re_acked_copy = None;
        x.earlier_acks = vec![earlier_ack(cseq, copies, at_ms)];
        call
    };
    let own = |call: &Call| {
        let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
        let x = call::helpers::sent_exchange(d).expect("the INVITE's exchange");
        (x.copies_received, x.re_acked_copy)
    };

    assert_eq!(
        earlier_count(&merge_exempt(next(2, 1_000), &earlier(7, 9_000)), cseq),
        Some((7, Some(ReAckedCopy { copy: 7, at_ms: 9_000 }))),
        "the count on the earlier ACK rises to the earlier INVITE's own"
    );
    assert_eq!(
        own(&merge_exempt(earlier(7, 9_000), &next(9, 12_000))),
        (9, Some(ReAckedCopy { copy: 9, at_ms: 12_000 })),
        "the earlier INVITE's own count rises to the one on its earlier ACK"
    );
    assert_eq!(
        earlier_count(&merge_exempt(next(9, 12_000), &earlier(7, 9_000)), cseq),
        Some((9, Some(ReAckedCopy { copy: 9, at_ms: 12_000 }))),
        "a higher count on the earlier ACK stays"
    );
}

/// A copy that sent two more INVITEs keeps the ACK of the 2xx two back
/// second among its earlier ACKs; a copy that sent one keeps it first. A
/// merge matches the two by that 2xx's CSeq, wherever each keeps it, and
/// keeps the higher count and the later re-ACKed copy.
#[test]
fn the_counts_on_earlier_acks_merge_by_cseq_wherever_each_copy_keeps_them() {
    let base = {
        let call = call();
        let d = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog");
        d.sent_invite.as_ref().expect("the INVITE's record").outbound_cseq
    };
    let after = |more: i64, copies: u32, at_ms: i64| {
        let mut call = call();
        let d = call.b_legs[0].dialogs.confirmed_mut().expect("the confirmed dialog");
        let record = d.sent_invite.as_mut().expect("the INVITE's record");
        record.outbound_cseq = base + more;
        let older = (1..more).rev().map(|n| earlier_ack(base + n, 0, 0));
        let mut acks: Vec<EarlierAck> = older.collect();
        acks.push(earlier_ack(base, copies, at_ms));
        record.invite.as_mut().expect("the INVITE's exchange").earlier_acks = acks;
        call
    };
    let one_more = after(1, 3, 2_000);
    let two_more = after(2, 6, 5_000);
    assert_eq!(
        earlier_count(&merge_exempt(two_more.clone(), &one_more), base),
        Some((6, Some(ReAckedCopy { copy: 6, at_ms: 5_000 }))),
        "the container's higher stays"
    );
    assert_eq!(
        earlier_count(&merge_exempt(one_more, &two_more), base),
        Some((6, Some(ReAckedCopy { copy: 6, at_ms: 5_000 }))),
        "the count kept first rises to the one kept second"
    );
}

/// The merge takes the container whole and the other copy's exempt fields:
/// the higher sequences, the union of the CDR events and of the rings.
#[test]
fn a_merge_keeps_the_container_and_raises_the_exempt_fields() {
    let mut container = call();
    container.cdr_events = vec![bye_event("a")];
    container.a_leg.messages.entries = vec![entry(1), entry(3)];
    let mut other = call();
    other.a_leg.dialogs.confirmed_mut().expect("the answered dialog").our_cseq = 9000;
    other.cdr_events = vec![bye_event("a"), bye_event("b-1")];
    other.a_leg.messages.entries = vec![entry(1), entry(2)];
    other.timer_generation = 40;
    other.callback_context = Some("the other copy's".into());

    let merged = merge_exempt(container.clone(), &other);
    let d = merged.a_leg.dialogs.confirmed().expect("the answered dialog");
    assert_eq!(d.our_cseq, 9000, "the higher sequence");
    assert_eq!(merged.cdr_events, vec![bye_event("a"), bye_event("b-1")]);
    let seqs: Vec<u32> = merged.a_leg.messages.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
    assert_eq!(merged.timer_generation, 40);
    assert_eq!(merged.callback_context, container.callback_context, "a compared field");
}

/// `event` at `timestamp`.
fn at(mut event: CdrEvent, timestamp: i64) -> CdrEvent {
    event.timestamp = timestamp;
    event
}

/// An event both copies hold, read through two clock frames a few
/// milliseconds apart, is one event; one the other copy alone holds is
/// added, even a near twin of an event both hold (ADR-0055 §9).
#[test]
fn the_union_counts_an_event_both_copies_hold_once_across_clock_frames() {
    let mut container = call();
    container.cdr_events = vec![at(bye_event("a"), 1_000)];
    container.a_leg.messages.entries = vec![entry(1)];
    let mut other = call();
    other.cdr_events = vec![at(bye_event("a"), 1_900), at(bye_event("a"), 1_003)];
    let mut skewed = entry(1);
    skewed.at_ms += 4;
    other.a_leg.messages.entries = vec![skewed];

    let merged = merge_exempt(container, &other);
    let instants: Vec<i64> = merged.cdr_events.iter().map(|e| e.timestamp).collect();
    assert_eq!(instants, [1_000, 1_900], "the shared event once, the other's own added");
    assert_eq!(merged.a_leg.messages.entries.len(), 1, "the shared entry once");
}

/// Two forks' provisionals on one leg, both copies holding both, the other
/// copy's read half a second off: each pairs with its own, none is doubled.
#[test]
fn provisionals_of_two_forks_pair_in_instant_order() {
    let ringing = |timestamp| CdrEvent {
        event_type: CdrEventType::Provisional,
        timestamp,
        leg_id: "b-1".into(),
        status_code: Some(180),
        reason: None,
        decision_ordinal: 0,
    };
    let mut container = call();
    container.cdr_events = vec![ringing(0), ringing(900)];
    let mut other = call();
    other.cdr_events = vec![ringing(500), ringing(1_400)];

    let merged = merge_exempt(container, &other);
    let instants: Vec<i64> = merged.cdr_events.iter().map(|e| e.timestamp).collect();
    assert_eq!(instants, [0, 900], "two provisionals, as each copy holds");
}

/// An event pairs within its frames' reach alone: one the other copy lacks,
/// too early for any of the other's, takes none of them, and one past the
/// reach of the last is the other's own.
#[test]
fn an_event_out_of_reach_pairs_with_none() {
    let mut container = call();
    container.cdr_events = vec![at(bye_event("a"), 5_000), at(bye_event("a"), 0)];
    let mut other = call();
    other.cdr_events = vec![at(bye_event("a"), 7_001), at(bye_event("a"), 7_000)];

    let merged = merge_exempt(container, &other);
    let instants: Vec<i64> = merged.cdr_events.iter().map(|e| e.timestamp).collect();
    assert_eq!(instants, [5_000, 0, 7_001], "7000 is 5000 in the other's frame");
}
