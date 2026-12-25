//! The store as its copy tap feeds it: bob (UAS, `192.0.2.2:5070#bob`) rings
//! the SUT's INVITE (CSeq 1) with tag `B`, may send an INFO on the early
//! dialog, and ends it with a 487; alice (`192.0.2.1:5060#alice`) is the
//! caller. Each test states what the store keeps and what it tells.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rfc_rules::loss::{Fate, Side as Record};
use scenario_harness::dialogs::{DialogEnd, Ending};
use scenario_harness::realcall::LostMessage;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipResponse};

use super::LossStore;
use crate::mux::{CopyTap, Datagram, Lane};

const SUT: &str = "192.0.2.9:5060";

fn sut() -> SocketAddr {
    SUT.parse().unwrap()
}

fn bob() -> Lane {
    Lane::new("192.0.2.2:5070".parse().unwrap(), Some("bob"), Some("bob"))
}

fn alice() -> Lane {
    Lane::new("192.0.2.1:5060".parse().unwrap(), Some("alice"), None)
}

/// bob's response `status` to the SUT's INVITE, tagged `tag`.
fn bob_invite_response(status: u16, tag: &str, extra: &str) -> String {
    format!(
        "SIP/2.0 {status} X\r\nVia: SIP/2.0/UDP {SUT};branch=z9hG4bK-s1\r\n\
         From: <sip:s@host>;tag=S\r\nTo: <sip:b@host>;tag={tag}\r\nCall-ID: c1@host\r\n\
         CSeq: 1 INVITE\r\n{extra}Content-Length: 0\r\n\r\n"
    )
}

/// bob's request `method` on the early dialog, CSeq `cseq`, branch `branch`.
fn bob_request(method: &str, cseq: u32, branch: &str) -> String {
    format!(
        "{method} sip:s@{SUT} SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.2:5070;branch={branch}\r\n\
         From: <sip:b@host>;tag=B\r\nTo: <sip:s@host>;tag=S\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    )
}

/// The SUT's 200 to bob's request `method` `cseq` on branch `branch`.
fn sut_ok(method: &str, cseq: u32, branch: &str) -> SipResponse {
    let raw = format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.2:5070;branch={branch}\r\n\
         From: <sip:b@host>;tag=B\r\nTo: <sip:s@host>;tag=S\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("a well-formed 200") {
        SipMessage::Response(r) => r,
        SipMessage::Request(_) => unreachable!(),
    }
}

const OWN_487: DialogEnd =
    DialogEnd { ending: Ending::Final { invite_cseq: 1, status: 487 }, by_peer: false };

fn send(store: &LossStore, lane: &Lane, raw: &str, fate: Fate) {
    store.sent(lane, &Datagram::sniff(raw.as_bytes()), sut(), fate);
}

fn depart(store: &LossStore, lane: &Lane, raw: &str) {
    store.departed(lane, &Datagram::sniff(raw.as_bytes()), sut());
}

fn take(store: &LossStore, lane: &Lane, raw: &str, fate: Fate) {
    let d = Datagram::sniff(raw.as_bytes());
    if fate == Fate::Delivered {
        store.arrived(lane, &d, sut());
    }
    store.received(lane, &d, sut(), fate);
}

/// What the store says of the INFO after bob's 180, then `then` in order.
fn info_ahead(then: impl FnOnce(&LossStore)) -> Option<bool> {
    let store = LossStore::new(true, None);
    send(&store, &bob(), &bob_invite_response(180, "B", ""), Fate::Delivered);
    then(&store);
    store.ahead_of_final().holds(&sut_ok("INFO", 1, "z9hG4bK-u1"), OWN_487)
}

/// An INFO that left before bob's 487 reached the SUT ahead of it, whether it
/// is the first copy or a re-send overtaking a held 487.
#[test]
#[ignore = "slow lane: loadgen"]
fn an_info_that_left_before_the_final_reached_ahead() {
    let (info, own_487) = (bob_request("INFO", 1, "z9hG4bK-u1"), bob_invite_response(487, "B", ""));
    let in_order = info_ahead(|s| {
        send(s, &bob(), &info, Fate::Delivered);
        send(s, &bob(), &own_487, Fate::Delivered);
    });
    assert_eq!(in_order, Some(true));
    let over_a_hold = info_ahead(|s| {
        send(s, &bob(), &info, Fate::Lost);
        send(s, &bob(), &own_487, Fate::Held);
        send(s, &bob(), &info, Fate::Delivered);
        depart(s, &bob(), &own_487);
    });
    assert_eq!(over_a_hold, Some(true));
}

/// An INFO whose first copy was lost and whose re-send left after the 487
/// reached the SUT behind it, though bob's early dialog had closed; with no
/// copy departed, or on the SUT's own final, the store cannot tell.
#[test]
#[ignore = "slow lane: loadgen"]
fn an_info_whose_first_departure_followed_the_final_did_not_reach_ahead() {
    let (info, own_487) = (bob_request("INFO", 1, "z9hG4bK-u1"), bob_invite_response(487, "B", ""));
    let behind = info_ahead(|s| {
        send(s, &bob(), &info, Fate::Lost);
        send(s, &bob(), &own_487, Fate::Delivered);
        send(s, &bob(), &info, Fate::Delivered);
    });
    assert_eq!(behind, Some(false));
    let never_left = info_ahead(|s| {
        send(s, &bob(), &info, Fate::Lost);
        send(s, &bob(), &own_487, Fate::Delivered);
    });
    assert_eq!(never_left, None);
    let store = LossStore::new(true, None);
    send(&store, &bob(), &bob_invite_response(180, "B", ""), Fate::Delivered);
    send(&store, &bob(), &info, Fate::Delivered);
    let peers = DialogEnd { by_peer: true, ..OWN_487 };
    assert_eq!(store.ahead_of_final().holds(&sut_ok("INFO", 1, "z9hG4bK-u1"), peers), None);
}

/// Another fork's 487 to the same INVITE, its To-tag not bob's, ends no
/// dialog of his: the INFO leaving after it is still ahead of his own 487.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_forks_final_is_no_end_of_the_uas_dialog() {
    let ahead = info_ahead(|s| {
        send(s, &bob(), &bob_invite_response(180, "V", ""), Fate::Delivered);
        send(s, &bob(), &bob_invite_response(487, "V", ""), Fate::Delivered);
        send(s, &bob(), &bob_request("INFO", 1, "z9hG4bK-u1"), Fate::Delivered);
        send(s, &bob(), &bob_invite_response(487, "B", ""), Fate::Delivered);
    });
    assert_eq!(ahead, Some(true));
}

/// A request a copy of which was lost, sent under a tag that opened no early
/// dialog (alice's, the caller's), leaves no departure: no final of its
/// sender's ends a dialog it is on.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_lost_request_under_a_tag_that_opened_no_early_dialog_leaves_no_departure() {
    let ringing = || {
        let store = LossStore::new(true, None);
        send(&store, &bob(), &bob_invite_response(180, "B", ""), Fate::Delivered);
        store
    };
    let info = format!(
        "INFO sip:s@{SUT} SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-a1\r\n\
         From: <sip:a@host>;tag=A\r\nTo: <sip:s@host>;tag=S2\r\nCall-ID: c0@host\r\n\
         CSeq: 2 INFO\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    );
    let store = ringing();
    send(&store, &alice(), &info, Fate::Lost);
    send(&store, &alice(), &info, Fate::Delivered);
    assert_eq!(store.held_bytes().departures, ringing().held_bytes().departures);
}

/// The SUT's keepalive OPTIONS `cseq` to bob, and bob's 200 to it.
fn keepalive(cseq: u32) -> (String, String) {
    let head = |start: &str| {
        format!(
            "{start}\r\nVia: SIP/2.0/UDP {SUT};branch=z9hG4bK-o{cseq}\r\n\
             From: <sip:s@host>;tag=S\r\nTo: <sip:b@host>;tag=B\r\nCall-ID: c1@host\r\n\
             CSeq: {cseq} OPTIONS\r\nContent-Length: 0\r\n\r\n"
        )
    };
    (head("OPTIONS sip:b@192.0.2.2:5070 SIP/2.0"), head("SIP/2.0 200 OK"))
}

/// Once bob's 200 confirmed his early dialog, a call with no loss keeps
/// nothing of the keepalives exchanged on it.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_keepalive_without_loss_adds_nothing() {
    let store = LossStore::new(false, None);
    send(&store, &bob(), &bob_invite_response(180, "B", ""), Fate::Delivered);
    send(&store, &bob(), &bob_invite_response(200, "B", ""), Fate::Delivered);
    let after_final = store.held_bytes();
    for cseq in 2..40 {
        let (options, ok) = keepalive(cseq);
        take(&store, &bob(), &options, Fate::Delivered);
        send(&store, &bob(), &ok, Fate::Delivered);
    }
    assert_eq!(store.held_bytes(), after_final, "no keepalive is kept");
}

/// On a call whose loss model loses, a delivered copy is kept for a
/// transaction's lifetime (64·T1): a lost re-send of it within that span
/// finds it, and the facts state the delivered copy first; past the span
/// the lost copy is the first the facts state.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_lost_resend_finds_the_delivered_copy_sent_within_a_transactions_lifetime() {
    let fates_after = |gap: Duration| async move {
        let store = LossStore::new(true, None);
        let ok = bob_invite_response(200, "B", "");
        send(&store, &bob(), &ok, Fate::Delivered);
        tokio::time::advance(gap).await;
        send(&store, &bob(), &ok, Fate::Lost);
        let facts = store.loss_facts().datagrams;
        facts.iter().map(|d| (d.fate, d.side)).collect::<Vec<(Fate, Record)>>()
    };
    let within = fates_after(Duration::from_secs(31)).await;
    assert_eq!(within, [(Fate::Delivered, Record::Sender), (Fate::Lost, Record::Sender)]);
    let past = fates_after(Duration::from_secs(33)).await;
    assert_eq!(past, [(Fate::Lost, Record::Sender)]);
}

/// What a test reads of a note: its leg, whether inbound, its status and the
/// responses taken before it.
type Noted = (Option<String>, bool, Option<u16>, Vec<(u16, String)>);

/// A held unreliable 180 is held in the facts and lost to the actors, who
/// may never see it before the final; a held 200 is neither lost nor noted.
/// A copy lost on its way to alice is noted inbound, after the responses she
/// took before it.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_held_ring_is_noted_lost_and_kept_held() {
    let store = LossStore::new(true, None);
    send(&store, &bob(), &bob_invite_response(180, "B", ""), Fate::Held);
    send(&store, &bob(), &bob_invite_response(200, "B", ""), Fate::Held);
    take(&store, &alice(), &bob_invite_response(100, "", ""), Fate::Delivered);
    take(&store, &alice(), &bob_invite_response(183, "B", ""), Fate::Lost);
    let fates: Vec<Fate> = store.loss_facts().datagrams.iter().map(|d| d.fate).collect();
    assert_eq!(fates, [Fate::Held, Fate::Held, Fate::Lost]);
    let notes: Vec<Noted> = store
        .notes()
        .all()
        .into_iter()
        .map(|m: LostMessage| (m.leg, m.inbound, m.status, m.arrived_before))
        .collect();
    assert_eq!(
        notes,
        [
            (Some("bob".to_string()), false, Some(180), vec![]),
            (None, true, Some(183), vec![(100, "INVITE".to_string())]),
        ]
    );
}

/// A watching sink is handed every lost copy noted before it watched, then
/// each new one once, and nothing after it stops watching or the store is
/// freed.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_sink_is_handed_each_lost_copy_once() {
    let store = LossStore::new(true, None);
    let notes = store.notes();
    let seen: Arc<Mutex<Vec<u32>>> = Arc::default();
    let sink = seen.clone();
    send(&store, &alice(), &bob_request("INFO", 2, "z9hG4bK-i2"), Fate::Lost);
    notes.watch(move |m| sink.lock().unwrap().push(m.cseq));
    send(&store, &alice(), &bob_request("INFO", 3, "z9hG4bK-i3"), Fate::Lost);
    notes.unwatch();
    send(&store, &alice(), &bob_request("INFO", 4, "z9hG4bK-i4"), Fate::Lost);
    assert_eq!(*seen.lock().unwrap(), [2, 3]);
    assert_eq!(notes.all().len(), 3);
    store.free();
    assert!(notes.all().is_empty() && store.loss_facts().datagrams.is_empty());
}

/// The notes read from the store take no note of their own: the store notes.
#[test]
#[ignore = "slow lane: loadgen"]
#[should_panic(expected = "noted by its source")]
fn the_notes_read_from_the_store_refuse_a_note() {
    let store = LossStore::new(true, None);
    send(&store, &alice(), &bob_request("INFO", 2, "z9hG4bK-i2"), Fate::Lost);
    let noted = store.notes().all().remove(0);
    store.notes().note(noted);
}
