//! The table at the top of the absorption module, row by row, over the pure
//! classification. The end-to-end ladders (both views over a real
//! UA-to-UA exchange) live in [`crate::agent`]'s tests.

use super::*;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;

const INVITE: &str =
    "INVITE sip:bob@10.0.0.2 SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

const OK: &str = "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

const BUSY: &str = "SIP/2.0 486 Busy Here\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

const HOP_ACK: &str = "ACK sip:bob@10.0.0.2 SIP/2.0\r\nMax-Forwards: 70\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 ACK\r\n\
    Content-Length: 0\r\n\r\n";

fn parse(raw: &str) -> SipMessage {
    CustomParser::new().parse(raw.as_bytes()).expect("the fixture parses")
}

fn sight(a: &Absorption, raw: &str) -> Sighting {
    a.sight(raw.as_bytes(), &parse(raw), tokio::time::Instant::now())
}

#[test]
fn a_retransmitted_invite_is_wire_only_and_the_tu_sees_one() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::Both);
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::WireOnly);
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::WireOnly);
    assert_eq!(a.wire_view().len(), 3);
    assert_eq!(a.tu_view().len(), 1);
}

#[test]
fn a_retransmitted_non_2xx_final_and_its_hop_ack_are_wire_only() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, BUSY).seen_by(), SeenBy::Both);
    assert_eq!(sight(&a, BUSY).seen_by(), SeenBy::WireOnly);
    // The ACK is hop-by-hop only once the INVITE server txn armed it.
    a.arm_hop_ack("c1".into(), "z9hG4bK-1".into());
    let ack = sight(&a, HOP_ACK);
    assert_eq!(ack.owner, Owner::TxnHopAck);
    assert_eq!(ack.seen_by(), SeenBy::WireOnly);
    assert_eq!(a.wire_view().len(), 3);
    assert_eq!(a.tu_view().len(), 1, "only the first 486 reached the TU");
}

#[test]
fn a_retransmitted_2xx_to_invite_is_seen_by_both_views() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, OK).seen_by(), SeenBy::Both);
    let again = sight(&a, OK);
    assert!(again.repeat, "it IS a byte-identical repeat");
    assert_eq!(again.seen_by(), SeenBy::Both, "2xx retransmission is end-to-end");
    assert_eq!(a.tu_view().len(), 2);
}

#[test]
fn every_ack_to_a_2xx_is_the_tus_including_a_re_sent_one() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, OK).seen_by(), SeenBy::Both);
    let ack = sight(&a, HOP_ACK);
    assert_eq!(ack.owner, Owner::Tu);
    // The core re-ACKs a retransmitted 2xx with the SAME ACK: a repeat on
    // the wire, and still the TU's — nothing absorbs an ACK to a 2xx.
    let again = sight(&a, HOP_ACK);
    assert!(again.repeat);
    assert_eq!(again.seen_by(), SeenBy::Both);
    assert_eq!(a.tu_view().len(), 3);
}

#[test]
fn a_2xx_and_the_ack_it_draws_key_on_the_same_dialog() {
    let (SipMessage::Response(ok), SipMessage::Request(ack)) = (parse(OK), parse(HOP_ACK)) else {
        panic!("the fixtures parse as a response and a request")
    };
    let key = ack_key_of_final(&ok).expect("a 2xx to an INVITE with a To-tag");
    assert_eq!(key, ("c1".to_string(), 1, "b1".to_string()));
    assert_eq!(ack_key_of_ack(&ack), Some(key), "one key, read from either end");
    // Nothing else draws a core-sent ACK: not a non-2xx, not another method.
    let SipMessage::Response(busy) = parse(BUSY) else { panic!("a response") };
    assert_eq!(ack_key_of_final(&busy), None);
    let SipMessage::Request(invite) = parse(INVITE) else { panic!("a request") };
    assert_eq!(ack_key_of_ack(&invite), None);
}

#[test]
fn the_key_separates_calls_transactions_and_methods() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::Both);
    // A branch reused across two calls is not one transaction.
    let other_call = INVITE.replace("Call-ID: c1", "Call-ID: c2");
    assert_eq!(sight(&a, &other_call).seen_by(), SeenBy::Both);
    // A fresh branch on a new CSeq is a new transaction (the same CSeq is a
    // merged request, §8.2.2.2).
    let next = INVITE.replace("z9hG4bK-1", "z9hG4bK-2").replace("CSeq: 1 ", "CSeq: 2 ");
    assert_eq!(sight(&a, &next).seen_by(), SeenBy::Both);
    // A CANCEL sharing the INVITE's branch is its own server transaction.
    let cancel = INVITE
        .replace("INVITE sip:bob@10.0.0.2 SIP/2.0", "CANCEL sip:bob@10.0.0.2 SIP/2.0")
        .replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL");
    assert_eq!(sight(&a, &cancel).seen_by(), SeenBy::Both);
}

#[test]
fn same_key_different_bytes_surfaces_and_then_dedups_on_its_own() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::Both);
    let mutated = INVITE.replace("Call-ID: c1", "Call-ID: c1\r\nX-Mutant: yes");
    assert_eq!(sight(&a, &mutated).seen_by(), SeenBy::Both);
    assert_eq!(sight(&a, &mutated).seen_by(), SeenBy::WireOnly);
}

#[test]
fn a_forked_2xx_is_a_real_signal_not_a_repeat() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, OK).seen_by(), SeenBy::Both);
    let fork = sight(&a, &OK.replace(";tag=b1", ";tag=b2"));
    assert!(!fork.repeat);
    assert_eq!(fork.seen_by(), SeenBy::Both);
}

/// A key remembers every image sighted under it: the 2xx of fork `b1` again
/// after its sibling `b2`'s is a repeat of `b1`'s, still the TU's to re-ACK
/// (RFC 3261 §13.2.2.4).
#[test]
fn a_forked_2xx_retransmitted_after_its_sibling_is_a_repeat_of_its_fork() {
    let a = Absorption::transaction_view();
    sight(&a, OK);
    sight(&a, &OK.replace(";tag=b1", ";tag=b2"));
    let again = sight(&a, OK);
    assert!(again.repeat);
    assert_eq!(again.seen_by(), SeenBy::Both);
}

/// A key remembers every image sighted under it: an INVITE again after a
/// byte-different copy of its transaction repeats the first, and the
/// transaction layer absorbs it (RFC 3261 §17.2.1).
#[test]
fn an_invite_retransmitted_after_a_byte_different_copy_is_absorbed() {
    let a = Absorption::transaction_view();
    sight(&a, INVITE);
    sight(&a, &INVITE.replace("Call-ID: c1", "Call-ID: c1\r\nX-Mutant: yes"));
    let again = sight(&a, INVITE);
    assert!(again.repeat);
    assert_eq!(again.owner, Owner::TxnDuplicate);
}

#[test]
fn a_provisional_is_never_deduped_because_ring_again_is_observable() {
    let a = Absorption::transaction_view();
    let ringing = OK.replace("SIP/2.0 200 OK", "SIP/2.0 180 Ringing");
    assert!(!sight(&a, &ringing).repeat);
    assert!(!sight(&a, &ringing).repeat);
    assert_eq!(a.tu_view().len(), 2);
}

/// A provisional still surfaces each time (ring again is observable), and
/// one byte-identical to an earlier arrival is known as a repeat the UAC core
/// learns nothing from (RFC 3261 §13.2.2.1); another To-tag is a new one.
#[test]
fn a_byte_identical_provisional_is_known_as_a_repeat() {
    let a = Absorption::transaction_view();
    let ringing = OK.replace("SIP/2.0 200 OK", "SIP/2.0 180 Ringing");
    let provisional = |raw: &str| match parse(raw) {
        SipMessage::Response(r) => r,
        SipMessage::Request(_) => panic!("a response"),
    };
    sight(&a, &ringing);
    assert!(!a.repeats_a_provisional(&provisional(&ringing)), "the first 180 is news");
    assert_eq!(sight(&a, &ringing).seen_by(), SeenBy::Both, "a repeat still surfaces");
    assert!(a.repeats_a_provisional(&provisional(&ringing)));
    let other_fork = ringing.replace("tag=b1", "tag=b2");
    sight(&a, &other_fork);
    assert!(!a.repeats_a_provisional(&provisional(&other_fork)), "another fork is news");
}

#[test]
fn dedup_off_puts_every_repeat_back_in_the_tu_view() {
    let a = Absorption::transaction_view();
    a.disable_dedup();
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::Both);
    assert_eq!(sight(&a, INVITE).seen_by(), SeenBy::Both);
    assert_eq!(a.wire_view().len(), a.tu_view().len());
}

#[test]
fn hop_ack_ownership_survives_dedup_being_off() {
    let a = Absorption::transaction_view();
    a.disable_dedup();
    a.arm_hop_ack("c1".into(), "z9hG4bK-1".into());
    assert_eq!(sight(&a, HOP_ACK).owner, Owner::TxnHopAck);
    assert!(a.hop_ack_is_fulfilled("c1", "z9hG4bK-1"));
}

const RINGING_SENT: &str = "SIP/2.0 180 Ringing\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

/// A copy of an INVITE this endpoint answered — its branch and sent-by,
/// whatever else a proxy stamped on it — draws the latest provisional again
/// (RFC 3261 §17.2.1), and nothing once a 2xx left (RFC 6026 §7.1).
#[test]
fn a_copy_of_an_answered_invite_draws_its_latest_provisional_again() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).owner, Owner::Tu);
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    a.note_sent(&parse(RINGING_SENT), RINGING_SENT.as_bytes(), dst, 0);
    let restamped = INVITE.replace("Call-ID: c1", "Call-ID: c1\r\nX-Restamped: yes");
    assert_eq!(sight(&a, &restamped).owner, Owner::TxnCompleted);
    assert_eq!(a.take_repeats(), vec![(RINGING_SENT.as_bytes().to_vec(), dst)]);
    a.note_sent(&parse(OK), OK.as_bytes(), dst, 0);
    assert_eq!(sight(&a, &restamped).owner, Owner::TxnDuplicate, "Accepted absorbs it");
    assert!(a.take_repeats().is_empty(), "a 2xx is the TU's to repeat");
}

/// A copy that arrived after the provisional but before the 2xx left, and is
/// read only once the 2xx is out, is absorbed with nothing drawn: the 2xx
/// already answers it, and no provisional follows a final.
#[test]
fn a_copy_queued_behind_a_later_answer_draws_nothing() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).owner, Owner::Tu);
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    a.note_sent(&parse(RINGING_SENT), RINGING_SENT.as_bytes(), dst, 0);
    a.note_sent(&parse(OK), OK.as_bytes(), dst, 1);
    let restamped = INVITE.replace("Call-ID: c1", "Call-ID: c1\r\nX-Restamped: yes");
    assert_eq!(sight(&a, &restamped).owner, Owner::TxnDuplicate);
    assert!(a.take_repeats().is_empty(), "nothing drawn after the 2xx");
}

/// An INVITE of another transaction carrying the Call-ID, From-tag and
/// CSeq of one received is a merged request: answered 482, below the TU
/// (RFC 3261 §8.2.2.2).
#[test]
fn a_merged_invite_is_answered_482() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INVITE).owner, Owner::Tu);
    let merged = INVITE.replace("z9hG4bK-1", "z9hG4bK-merged");
    assert_eq!(sight(&a, &merged).owner, Owner::TxnCompleted);
    let repeats = a.take_repeats();
    assert_eq!(repeats.len(), 1, "one answer");
    let answer = String::from_utf8_lossy(&repeats[0].0).to_string();
    assert!(answer.starts_with("SIP/2.0 482 "), "{answer}");
    assert!(answer.contains("branch=z9hG4bK-merged"), "on the merged transaction: {answer}");
    let next = INVITE.replace("z9hG4bK-1", "z9hG4bK-next").replace("CSeq: 1 ", "CSeq: 2 ");
    assert_eq!(sight(&a, &next).owner, Owner::Tu, "a new CSeq is a new request");
}

const INFO: &str = "INFO sip:bob@10.0.0.2 SIP/2.0\r\nMax-Forwards: 70\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-2;rport=5060\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 2 INFO\r\n\
    Content-Length: 0\r\n\r\n";

const INFO_OK: &str = "SIP/2.0 200 OK\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-2;rport=5060\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 2 INFO\r\n\
    Content-Length: 0\r\n\r\n";

/// A copy of a non-INVITE request this endpoint received — its branch,
/// sent-by and method, whatever a proxy stamped on its Via — is the
/// transaction layer's: absorbed while no final left, drawing the final
/// again once one did (RFC 3261 §17.2.2); a request of another
/// transaction is the TU's.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_answered_non_invite_request_draws_its_final_again() {
    let a = Absorption::transaction_view();
    assert_eq!(sight(&a, INFO).owner, Owner::Tu);
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    a.note_sent(&parse(INFO_OK), INFO_OK.as_bytes(), dst, 0);
    let restamped = INFO.replace("rport=5060", "rport=5061");
    let copy = sight(&a, &restamped);
    assert_eq!(copy.owner, Owner::TxnCompleted);
    assert_eq!(
        a.take_repeats(),
        vec![(INFO_OK.as_bytes().to_vec(), dst)],
        "the final, byte for byte, where it went",
    );
    let other = INFO.replace("z9hG4bK-2", "z9hG4bK-3");
    assert_eq!(sight(&a, &other).owner, Owner::Tu, "another branch is another transaction");

    // A copy that arrived before the final — while the transaction was
    // open, or still queued when the final left — is absorbed with
    // nothing sent.
    let early = Absorption::transaction_view();
    sight(&early, INFO);
    assert_eq!(sight(&early, &restamped).owner, Owner::TxnDuplicate, "open: absorbed");
    early.note_sent(&parse(INFO_OK), INFO_OK.as_bytes(), dst, 1);
    assert_eq!(sight(&early, &restamped).owner, Owner::TxnDuplicate, "queued before it");
    assert!(early.take_repeats().is_empty());
    assert_eq!(sight(&early, &restamped).owner, Owner::TxnCompleted, "arrived after it");
    tokio::time::sleep(std::time::Duration::from_millis(64 * 500)).await;
    let later = INFO.replace("rport=5060", "rport=5062");
    assert_eq!(sight(&a, &later).owner, Owner::Tu, "Timer J ends the transaction");
}

/// A repeat of a non-2xx final this endpoint ACKed draws the ACK again until
/// Timer D, 32 s from the first ACK, ends its transaction (RFC 3261
/// §17.1.1.2); a re-sent ACK does not restart it.
#[tokio::test(start_paused = true)]
async fn a_repeated_non_2xx_final_to_its_own_invite_draws_its_ack_again() {
    let a = Absorption::transaction_view();
    let SipMessage::Response(busy) = parse(BUSY) else { unreachable!() };
    assert!(a.rejected_ack_for(&busy).is_none(), "nothing to repeat before the ACK left");
    let dst: SocketAddr = "10.0.0.2:5060".parse().unwrap();
    a.note_sent(&parse(HOP_ACK), HOP_ACK.as_bytes(), dst, 0);
    assert_eq!(a.rejected_ack_for(&busy), Some((HOP_ACK.as_bytes().to_vec(), dst)));
    let SipMessage::Response(ok) = parse(OK) else { unreachable!() };
    assert!(a.rejected_ack_for(&ok).is_none(), "a 2xx is the UAC core's to re-ACK");
    tokio::time::sleep(std::time::Duration::from_secs(31)).await;
    a.note_sent(&parse(HOP_ACK), HOP_ACK.as_bytes(), dst, 0);
    assert!(a.rejected_ack_for(&busy).is_some(), "inside Timer D");
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(a.rejected_ack_for(&busy).is_none(), "Timer D ended the transaction");
}

const RELIABLE_183: &str = "SIP/2.0 183 Session Progress\r\nContact: <sip:fixture@192.0.2.98>\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Require: 100rel\r\n\
    RSeq: 7\r\n\
    Content-Length: 0\r\n\r\n";

/// The PRACK of `RELIABLE_183` when `rseq` is 7.
fn prack(rseq: u32) -> String {
    format!(
        "PRACK sip:bob@10.0.0.2 SIP/2.0\r\nMax-Forwards: 70\r\n\
        Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-p{rseq}\r\n\
        From: <sip:alice@10.0.0.1>;tag=a1\r\n\
        To: <sip:bob@10.0.0.2>;tag=b1\r\n\
        Call-ID: c1\r\n\
        CSeq: 2 PRACK\r\n\
        RAck: {rseq} 1 INVITE\r\n\
        Content-Length: 0\r\n\r\n"
    )
}

/// A reliable provisional goes again after T1, the interval doubling with no
/// cap, until 64·T1 (RFC 3262 §3); its PRACK, or the INVITE's final, ends the
/// ladder, and a PRACK of another RSeq does not.
#[tokio::test(start_paused = true)]
async fn a_reliable_provisional_goes_again_until_its_prack_or_the_final() {
    use std::time::Duration;
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    let SipMessage::Response(p183) = parse(RELIABLE_183) else { unreachable!() };
    let start = tokio::time::Instant::now();

    let ladder = unpracked::Unpracked::default();
    ladder.note_sent(&p183, RELIABLE_183.as_bytes(), dst);
    let mut sent_at = Vec::new();
    while let Some(due) = ladder.next_due() {
        let sent = ladder.take_due(due);
        assert!(sent.iter().all(|(wire, to)| wire == RELIABLE_183.as_bytes() && *to == dst));
        if !sent.is_empty() {
            sent_at.push(due - start);
        }
    }
    let ms = |v: &[u64]| v.iter().map(|&n| Duration::from_millis(n)).collect::<Vec<_>>();
    assert_eq!(sent_at, ms(&[500, 1_500, 3_500, 7_500, 15_500, 31_500]), "no cap, 64·T1");

    let pracked = unpracked::Unpracked::default();
    pracked.note_sent(&p183, RELIABLE_183.as_bytes(), dst);
    let SipMessage::Request(other) = parse(&prack(8)) else { unreachable!() };
    pracked.sight(&other);
    assert!(pracked.next_due().is_some(), "a PRACK of another RSeq leaves it");
    let SipMessage::Request(its) = parse(&prack(7)) else { unreachable!() };
    pracked.sight(&its);
    assert_eq!(pracked.next_due(), None, "its PRACK ends it");

    let answered = unpracked::Unpracked::default();
    answered.note_sent(&p183, RELIABLE_183.as_bytes(), dst);
    let SipMessage::Response(busy) = parse(BUSY) else { unreachable!() };
    answered.note_sent(&busy, BUSY.as_bytes(), dst);
    assert_eq!(answered.next_due(), None, "the INVITE's final ends it");
}

#[test]
fn a_kept_final_counts_the_acks_of_its_invite_only_once_asked() {
    let a = Absorption::transaction_view();
    let dst: std::net::SocketAddr = "10.0.0.1:5060".parse().unwrap();
    a.note_sent(&parse(BUSY), BUSY.as_bytes(), dst, 0);
    sight(&a, HOP_ACK);
    assert!(a.kept().final_out.is_none(), "nothing is kept before asked");
    a.keep_for_copy();
    a.note_sent(&parse(BUSY), BUSY.as_bytes(), dst, 0);
    a.note_sent(&parse(OK), OK.as_bytes(), dst, 0);
    sight(&a, HOP_ACK);
    sight(&a, HOP_ACK);
    let kept = a.kept();
    let (image, status) = kept.final_out.expect("the first final is kept");
    assert_eq!((status, image.wire.as_slice(), image.dst), (486, BUSY.as_bytes(), dst));
    assert_eq!(kept.acks_in, 2);
}

#[test]
fn a_kept_invite_records_its_first_final_and_every_answer() {
    let a = Absorption::transaction_view();
    let dst: std::net::SocketAddr = "10.0.0.2:5060".parse().unwrap();
    a.keep_for_copy();
    a.note_sent(&parse(INVITE), INVITE.as_bytes(), dst, 0);
    sight(&a, BUSY);
    sight(&a, BUSY);
    let kept = a.kept();
    assert_eq!(kept.invite.expect("the INVITE is kept").cseq, 1);
    let busy = Answer { status: 486, to_tag: "b1".into() };
    assert_eq!(kept.final_in.map(|(_, f)| f), Some(busy.clone()));
    assert_eq!(kept.invite_answers, vec![busy.clone(), busy]);
}

/// A sent non-INVITE request is due again on Timer E and awaits its answer
/// until its final or 64·T1 (RFC 3261 §17.1.2.2), whatever the endpoint's
/// scenario still does.
#[tokio::test(start_paused = true)]
async fn a_sent_request_is_due_again_until_its_final() {
    let dst: SocketAddr = "10.0.0.2:5060".parse().unwrap();
    let start = tokio::time::Instant::now();
    let a = Absorption::transaction_view();
    a.note_sent(&parse(INFO), INFO.as_bytes(), dst, 0);
    assert_eq!(a.take_due_requests(start), (vec![], true), "not due before T1");
    let t1 = start + std::time::Duration::from_millis(500);
    assert_eq!(a.take_due_requests(t1), (vec![(INFO.as_bytes().to_vec(), dst)], true));
    sight(&a, INFO_OK);
    assert_eq!(a.take_due_requests(t1), (vec![], false), "its final ends it");
    let timer_f = start + std::time::Duration::from_millis(64 * 500);
    assert_eq!(a.take_due_requests(timer_f), (vec![], false));
    assert_eq!(a.given_up(), vec![], "an answered request is never given up");

    let unanswered = Absorption::transaction_view();
    unanswered.note_sent(&parse(INFO), INFO.as_bytes(), dst, 0);
    assert_eq!(unanswered.take_due_requests(timer_f), (vec![], false), "given up at 64·T1");
    let info = GivenUp::Request { method: "INFO".to_string(), out_of_dialog: false };
    assert_eq!(unanswered.given_up(), vec![info], "and kept as given up");
}

/// Every instant, since its sending, at which `wire` goes again unanswered, and
/// what the endpoint gives up once 64·T1 passed.
async fn sent_again_at(wire: &str) -> (Vec<u64>, Vec<GivenUp>) {
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    let start = tokio::time::Instant::now();
    let a = Absorption::transaction_view();
    a.note_sent(&parse(wire), wire.as_bytes(), dst, 0);
    let mut again = Vec::new();
    while let Some(due) = a.next_due() {
        let ms = u64::try_from((due - start).as_millis()).unwrap();
        again.extend(a.take_due(due).iter().map(|_| ms));
    }
    (again, a.given_up())
}

/// Over a connection no request and no non-2xx final goes again (RFC 3261
/// §17.1.1.2, §17.1.2.2, §17.2.1), and each is given up at 64·T1 as over UDP;
/// what one end owes the other end goes again on any transport: a 2xx to an
/// INVITE (§13.3.1.4) and a reliable provisional (RFC 3262 §3).
#[tokio::test(start_paused = true)]
async fn a_connection_carries_each_hop_by_hop_message_once() {
    let over = |wire: &str, via: &str| wire.replace("SIP/2.0/UDP", via);
    for via in ["SIP/2.0/TCP", "SIP/2.0/TLS"] {
        for wire in [INVITE, INFO, BUSY] {
            let (udp_again, udp_gave_up) = sent_again_at(wire).await;
            assert!(!udp_again.is_empty(), "over UDP it goes again: {wire}");
            let (again, gave_up) = sent_again_at(&over(wire, via)).await;
            assert_eq!(again, Vec::<u64>::new(), "{via}: {wire}");
            assert_eq!((gave_up.len(), gave_up), (1, udp_gave_up), "{via}: {wire}");
        }
        for wire in [OK, RELIABLE_183] {
            let udp = sent_again_at(wire).await;
            assert!(!udp.0.is_empty(), "over UDP it goes again: {wire}");
            assert_eq!(sent_again_at(&over(wire, via)).await, udp, "{via}: {wire}");
        }
    }
}

/// A provisional to a non-INVITE request sent over a connection starts no
/// repeat of it (RFC 3261 §17.1.2.2).
#[tokio::test(start_paused = true)]
async fn a_provisional_starts_no_repeat_over_a_connection() {
    let over = |wire: &str| wire.replace("SIP/2.0/UDP", "SIP/2.0/TCP");
    let dst: SocketAddr = "10.0.0.2:5060".parse().unwrap();
    let start = tokio::time::Instant::now();
    let a = Absorption::transaction_view();
    a.note_sent(&parse(&over(INFO)), over(INFO).as_bytes(), dst, 0);
    sight(&a, &over(INFO_OK).replace("200 OK", "100 Trying"));
    assert_eq!(a.next_due(), Some(start + std::time::Duration::from_millis(64 * 500)));
}

/// The order the eight copies of `wire` that differ in `slot` go again in,
/// all due in one instant on the call `call_id`, once first sent in the order
/// `sent`.
fn order_due(wire: &str, slot: &str, call_id: &str, sent: [usize; 8]) -> Vec<usize> {
    let dst: SocketAddr = "10.0.0.1:5060".parse().unwrap();
    let of_call = wire.replace("Call-ID: c1", &format!("Call-ID: {call_id}"));
    let copies: Vec<String> =
        (0..8).map(|n| of_call.replace(slot, &format!("{slot}{n}"))).collect();
    let a = Absorption::transaction_view();
    for n in sent {
        a.note_sent(&parse(&copies[n]), copies[n].as_bytes(), dst, 0);
    }
    let due = a.take_due(a.next_due().expect("all due at T1"));
    assert_eq!(due.len(), copies.len(), "each goes again: {due:?}");
    due.iter()
        .map(|(wire, _)| copies.iter().position(|c| c.as_bytes() == wire).expect("one of them"))
        .collect()
}

/// The finals, the requests and the reliable provisionals due in one instant
/// each go in an order their call alone draws: whatever order they were first
/// sent in, and another one on another call.
#[tokio::test(start_paused = true)]
async fn datagrams_due_in_one_instant_go_in_an_order_their_call_draws() {
    let kinds = [(BUSY, "tag=b1"), (INFO, "branch=z9hG4bK-"), (RELIABLE_183, "tag=b1")];
    for (wire, slot) in kinds {
        let order = order_due(wire, slot, "c1", [5, 2, 7, 0, 3, 6, 1, 4]);
        assert_eq!(order, order_due(wire, slot, "c1", [0, 1, 2, 3, 4, 5, 6, 7]), "{wire}");
        assert_ne!(order, order_due(wire, slot, "c2", [5, 2, 7, 0, 3, 6, 1, 4]), "{wire}");
    }
}
