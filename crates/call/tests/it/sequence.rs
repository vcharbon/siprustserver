//! The in-dialog requests two copies of one call carry
//! (`call::helpers::sequence`): the higher of the two sequences is what the
//! next request continues from (RFC 3261 §12.2.1.1), and a relay one copy
//! awaits a final for is held by the other only as that relay.

use crate::common;
use call::helpers::{close_untaken_invite, holds_records_of, raise_sequences, settled_in};
use call::model::{
    Call, Dialog, DialogState, DialogUsage, HostPort, RelayOwner, RequestOrigin, RequestRecord,
    SentRequest, KEEPALIVE_AUTHOR,
};
use call::testkit::own_invite;

/// The worker that relayed the copy's requests.
fn by() -> RelayOwner {
    RelayOwner::new("w1", "w1-boot-2")
}

fn caller_mut(call: &mut Call) -> &mut Dialog {
    call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog")
}

fn callee_mut(call: &mut Call) -> &mut Dialog {
    call.b_legs[0].dialogs.confirmed_mut().expect("the callee's dialog")
}

/// `call` relaying one more `method` toward the caller, awaiting its final.
fn relaying(call: Call, method: &str) -> Call {
    relaying_by(call, method, by())
}

/// `call` relaying one more `method` toward the caller as `owner`.
fn relaying_by(mut call: Call, method: &str, owner: RelayOwner) -> Call {
    let d = caller_mut(&mut call);
    d.our_cseq += 1;
    d.requests.push(RequestRecord {
        method: method.into(),
        outbound_cseq: d.our_cseq,
        inbound_cseq: 2001,
        source_vias: Vec::new(),
        source_call_id: String::new(),
        source_from: String::new(),
        source_dialog: None,
        source_to: String::new(),
        origin: Default::default(),
        usage: Default::default(),
        sent: None,
        deadline_ms: None,
        cancelled: false,
        cancel_relayed: false,
        cancel_image: None,
        offered_100rel: false,
        offered: false,
        offer_crossed: None,
        source_timestamp: None,
        relayed_by: owner,
        author: None,
        resend_barred: false,
        invite: None,
    });
    call
}

/// `call` probing the caller's dialog with this side's next request there, sent
/// by [`by`] under `branch`.
fn probing(mut call: Call, branch: &str) -> Call {
    let sent = SentRequest {
        branch: branch.into(),
        image: Vec::new(),
        destination: HostPort { host: "192.0.2.10".into(), port: 5060 },
    };
    let d = caller_mut(&mut call);
    d.our_cseq += 1;
    d.requests.push(RequestRecord {
        author: Some(KEEPALIVE_AUTHOR.into()),
        relayed_by: by(),
        ..RequestRecord::own("OPTIONS", d.our_cseq, sent, 32_000, DialogUsage::Session)
    });
    call
}

#[test]
fn a_record_holds_the_relays_of_a_copy_only_with_each_of_them() {
    let held = common::representative_call();
    let copy = relaying(held.clone(), "INFO");
    assert!(
        !holds_records_of(Some(&held), &copy, &by()),
        "the copy's INFO is in no record but its own"
    );
    assert!(holds_records_of(Some(&copy), &copy, &by()));
    assert!(
        holds_records_of(Some(&copy), &held, &by()),
        "a relay of the record's own is no relay of the copy"
    );
    let raised = raise_sequences(held.clone(), &copy);
    assert!(!holds_records_of(Some(&raised), &copy, &by()), "a raised sequence is not the relay");
    assert!(
        holds_records_of(Some(&held), &relaying(held.clone(), "INVITE"), &by()),
        "rounds read their own rule"
    );
}

/// A copy's own request and a request it holds for a later final are records
/// only it settles, as a relay is: the record must hold each, as the same
/// origin.
#[test]
fn a_record_holds_the_own_and_held_requests_of_a_copy_only_with_each_of_them() {
    let held = common::representative_call();
    for origin in [RequestOrigin::Own, RequestOrigin::Held] {
        let mut copy = relaying(held.clone(), "NOTIFY");
        caller_mut(&mut copy).requests.last_mut().expect("the record").origin = origin;
        assert!(
            !holds_records_of(Some(&held), &copy, &by()),
            "{origin:?}: in no record but its own"
        );
        assert!(holds_records_of(Some(&copy), &copy, &by()), "{origin:?}");
        let mut relay = copy.clone();
        caller_mut(&mut relay).requests.last_mut().expect("the record").origin =
            RequestOrigin::Relayed;
        assert!(!holds_records_of(Some(&relay), &copy, &by()), "{origin:?}: another origin");
    }
}

/// The final of a copy's keepalive probe is owed to no one: a record whose
/// dialog went past the probe, and a deleted one, hold all the copy keeps open.
#[test]
fn a_keepalive_probe_is_held_by_a_record_past_its_cseq_and_by_none() {
    let held = common::representative_call();
    let copy = probing(held.clone(), "z9hG4bK-copy");
    let mut past = raise_sequences(held.clone(), &copy);
    assert!(holds_records_of(Some(&past), &copy, &by()), "at the probe's CSeq");
    caller_mut(&mut past).our_cseq += 3;
    assert!(holds_records_of(Some(&past), &copy, &by()), "past it");
    assert!(holds_records_of(None, &copy, &by()), "the record's delete");
    let both = relaying(copy, "INFO");
    assert!(!holds_records_of(Some(&past), &both, &by()), "the INFO beside it is the copy's");
    assert!(!holds_records_of(None, &both, &by()));
}

/// A final above the dialog's local sequence reads as a request the record
/// lost (ADR-0055 §4, trigger 1): the record holds a probe only once its
/// sequence reached it.
#[test]
fn a_keepalive_probe_above_the_records_sequence_is_not_held() {
    let held = common::representative_call();
    let copy = probing(held.clone(), "z9hG4bK-copy");
    assert!(!holds_records_of(Some(&held), &copy, &by()));
}

/// A final at the CSeq of another request the record holds open reads as a
/// request it lost (ADR-0055 §4, trigger 2): both owners sent a request at the
/// probe's CSeq across a cut.
#[test]
fn a_keepalive_probe_at_the_cseq_of_another_open_request_is_not_held() {
    let held = common::representative_call();
    let copy = probing(held.clone(), "z9hG4bK-copy");
    let probed_too = probing(held.clone(), "z9hG4bK-record");
    assert!(!holds_records_of(Some(&probed_too), &copy, &by()), "the record's own probe");
    let relayed = relaying(held.clone(), "INFO");
    assert!(!holds_records_of(Some(&relayed), &copy, &by()), "a relay");
    let mut invited = held.clone();
    let d = caller_mut(&mut invited);
    d.our_cseq += 1;
    d.sent_invite = Some(RequestRecord::relayed("INVITE", d.our_cseq, 7));
    assert!(!holds_records_of(Some(&invited), &copy, &by()), "a re-INVITE");
    assert!(holds_records_of(Some(&copy), &copy, &by()), "the probe itself is no other request");
}

/// Both copies relayed a request at one CSeq across a cut: the record's relay
/// answers another originator's request, and is not the copy's.
#[test]
fn a_relay_at_the_same_cseq_for_another_request_is_not_the_copys() {
    let held = common::representative_call();
    let copy = relaying(held.clone(), "INFO");
    let mut other = relaying(held.clone(), "INFO");
    caller_mut(&mut other).requests.last_mut().expect("the INFO").inbound_cseq = 2002;
    assert!(!holds_records_of(Some(&other), &copy, &by()), "another originator CSeq");
    let mut other = relaying(held.clone(), "MESSAGE");
    caller_mut(&mut other).requests.last_mut().expect("the relay").method = "info".into();
    assert!(!holds_records_of(Some(&other), &copy, &by()), "methods compare by spelling");
}

/// A retired dialog's relays still await their finals (RFC 3261 §8.1.3.3).
#[test]
fn a_retired_dialogs_open_relays_are_relays_of_the_copy() {
    let held = common::representative_call();
    let mut copy = relaying(held.clone(), "INFO");
    let d = caller_mut(&mut copy);
    d.state = DialogState::Retired;
    assert!(!holds_records_of(Some(&held), &copy, &by()));
    assert!(holds_records_of(Some(&copy), &copy, &by()));
}

/// A worker restarted under the same ordinal is another worker: a relay its
/// former boot made returns there, and is none of the restarted worker's
/// (ADR-0055 §6).
#[test]
fn a_relay_a_former_boot_of_the_ordinal_made_is_not_the_workers() {
    let held = common::representative_call();
    let copy = relaying_by(held.clone(), "INFO", RelayOwner::new("w1", "w1-boot-1"));
    assert!(holds_records_of(Some(&held), &copy, &by()));
    assert!(holds_records_of(None, &copy, &by()), "nor on the record's delete");
    assert!(!holds_records_of(None, &copy, &RelayOwner::new("w1", "w1-boot-1")));
}

#[test]
fn the_higher_of_each_sequence_is_taken_and_nothing_else() {
    let mut held = common::representative_call();
    callee_mut(&mut held).our_cseq += 2;
    let mut incoming = common::representative_call();
    caller_mut(&mut incoming).our_cseq += 1;
    let d = caller_mut(&mut incoming);
    d.peer_cseq = d.peer_cseq.map(|c| c + 3);
    incoming.message_count = Some(99);

    let raised = raise_sequences(held.clone(), &incoming);

    let caller = |c: &Call| c.a_leg.dialogs.confirmed().cloned().expect("the caller's dialog");
    let callee = |c: &Call| c.b_legs[0].dialogs.confirmed().cloned().expect("the callee's dialog");
    assert_eq!(caller(&raised).our_cseq, caller(&incoming).our_cseq);
    assert_eq!(caller(&raised).peer_cseq, caller(&incoming).peer_cseq);
    assert_eq!(callee(&raised).our_cseq, callee(&held).our_cseq, "never lowered");
    assert_eq!(raised.message_count, held.message_count, "no other fact comes in");
}

/// The CSeqs of the requests of `live` that `other` holds settled.
fn settled(other: &Call, live: &Call) -> Vec<i64> {
    settled_in(other, live).iter().map(|r| r.outbound_cseq).collect()
}

/// The request `cseq` as it left.
fn image(cseq: i64) -> SentRequest {
    SentRequest {
        branch: format!("z9hG4bK-sent-{cseq}"),
        image: Vec::new(),
        destination: HostPort { host: "127.0.0.3".into(), port: 5070 },
    }
}

/// `call` with the re-INVITE `cseq` sent toward the callee, no final taken.
fn reinviting(mut call: Call, cseq: i64) -> Call {
    callee_mut(&mut call).sent_invite = Some(own_invite(cseq, Some(image(cseq))));
    call
}

/// `call` with one more `method` sent toward the caller, no final taken.
fn sending(call: Call, method: &str) -> Call {
    let mut call = relaying(call, method);
    let request = caller_mut(&mut call).requests.last_mut().expect("the request relayed");
    request.sent = Some(image(request.outbound_cseq));
    call
}

/// A request is settled in the other owner's copy once that copy holds no
/// record of it, whoever sent it and on whichever leg.
#[test]
fn a_request_the_other_copy_holds_no_record_of_is_settled_there() {
    let answered = common::representative_call();
    let live = sending(sending(answered.clone(), "INFO"), "UPDATE");
    let update = live.a_leg.dialogs.confirmed().expect("the caller's dialog").our_cseq;
    let info = update - 1;
    assert_eq!(settled(&answered, &live), [info, update]);
    assert_eq!(settled(&live, &live), [0i64; 0], "open there too");
    let mut info_answered = live.clone();
    caller_mut(&mut info_answered).requests.retain(|r| r.outbound_cseq != info);
    assert_eq!(settled(&info_answered, &live), [info], "the UPDATE is open there");
}

/// A re-INVITE is settled in the other owner's copy once that copy no longer
/// awaits its final: closed, or followed by a later one.
#[test]
fn a_reinvite_the_other_copy_no_longer_awaits_is_settled_there() {
    let live = reinviting(common::representative_call(), 7);
    assert_eq!(settled(&live, &live), [0i64; 0], "awaited there too");
    let mut refused = live.clone();
    close_untaken_invite(callee_mut(&mut refused));
    assert_eq!(settled(&refused, &live), [7]);
    assert_eq!(settled(&reinviting(live.clone(), 8), &live), [7], "a later one followed");
    assert_eq!(settled(&live, &refused), [0i64; 0], "nothing is awaited here");
}

/// A request that never left awaits no final, and a dialog the other copy
/// lacks tells nothing of the requests sent on it.
#[test]
fn an_unsent_request_and_one_on_a_dialog_the_other_copy_lacks_are_not_settled() {
    let answered = common::representative_call();
    assert_eq!(settled(&answered, &relaying(answered.clone(), "INFO")), [0i64; 0], "never sent");
    let live = sending(answered.clone(), "INFO");
    let mut elsewhere = answered;
    caller_mut(&mut elsewhere).peer_tag = "another-dialog".into();
    assert_eq!(settled(&elsewhere, &live), [0i64; 0], "no such dialog there");
}

/// A leg's dialling INVITE is none of the in-dialog requests.
#[test]
fn a_dialling_invite_is_no_settled_request() {
    let answered = common::representative_call();
    let mut live = answered.clone();
    live.b_legs[0].invite = Some(own_invite(1, Some(image(1))));
    assert_eq!(settled(&answered, &live), [0i64; 0]);
}
