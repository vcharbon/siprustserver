//! The store as the provider a load call's dialog table asks while it
//! judges: bob (UAS, `192.0.2.2:5070#bob`) takes the SUT's requests on the
//! dialog `S`/`B`, each copy told to the store before bob's table sights it,
//! as the mux tells its copy tap before it delivers.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rfc_rules::loss::{Explanation, Fate};
use scenario_harness::dialogs::{
    DialogJudge, LossVantage, Sender, VerdictKind, DIALOG_CSEQ_BACKWARDS, DIALOG_CSEQ_SKIP,
    DIALOG_ENDED,
};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

use super::LossStore;
use crate::mux::{CopyTap, Datagram, Lane};

const SUT: &str = "192.0.2.9:5060";
const BOB: &str = "192.0.2.2:5070";

fn sut() -> SocketAddr {
    SUT.parse().unwrap()
}

fn bob() -> Lane {
    Lane::new(BOB.parse().unwrap(), Some("bob"), Some("bob"))
}

fn parsed(raw: &str) -> SipMessage {
    CustomParser::new().parse(raw.as_bytes()).expect("a well-formed message")
}

/// The SUT's request `method` numbered `cseq` to bob; on the dialog `S`/`B`
/// but for the INVITE.
fn sut_request(method: &str, cseq: u32) -> String {
    let to_tag = if method == "INVITE" { "" } else { ";tag=B" };
    format!(
        "{method} sip:b@{BOB} SIP/2.0\r\nVia: SIP/2.0/UDP {SUT};branch=z9hG4bK-{cseq}{method}\r\n\
         From: <sip:s@host>;tag=S\r\nTo: <sip:b@host>{to_tag}\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:s@{SUT}>\r\nMax-Forwards: 70\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// bob's 200 to the SUT's `method` numbered `cseq`.
fn bob_ok(method: &str, cseq: u32) -> String {
    bob_answer("200 OK", method, cseq)
}

/// bob's `status` to the SUT's `method` numbered `cseq`.
fn bob_answer(status: &str, method: &str, cseq: u32) -> String {
    format!(
        "SIP/2.0 {status}\r\nVia: SIP/2.0/UDP {SUT};branch=z9hG4bK-{cseq}{method}\r\n\
         From: <sip:s@host>;tag=S\r\nTo: <sip:b@host>;tag=B\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:b@{BOB}>\r\nContent-Length: 0\r\n\r\n"
    )
}

/// bob's request `method` numbered `cseq` to the SUT, on the dialog `B`/`S`.
fn bob_request(method: &str, cseq: u32) -> String {
    format!(
        "{method} sip:s@{SUT} SIP/2.0\r\nVia: SIP/2.0/UDP {BOB};branch=z9hG4bK-b{cseq}{method}\r\n\
         From: <sip:b@host>;tag=B\r\nTo: <sip:s@host>;tag=S\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:b@{BOB}>\r\nMax-Forwards: 70\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// The SUT's 200 to bob's `method` numbered `cseq`.
fn sut_ok(method: &str, cseq: u32) -> String {
    format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP {BOB};branch=z9hG4bK-b{cseq}{method}\r\n\
         From: <sip:b@host>;tag=B\r\nTo: <sip:s@host>;tag=S\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:s@{SUT}>\r\nContent-Length: 0\r\n\r\n"
    )
}

/// One copy on bob's lane, as the mux meets it.
enum Copy {
    /// The SUT's copy reaches bob, then his table sights it.
    Taken(String),
    /// The SUT's copy reaches bob and waits in his queue, unread.
    Arrives(String),
    /// bob's table sights the first copy still waiting in his queue.
    Read,
    /// The loss model drops the SUT's copy on its way to bob.
    Lost(String),
    /// bob sends it, his table noting it as it leaves.
    Sent(String),
    /// bob sends it, his table noting it, and the loss model drops it.
    SentLost(String),
    /// bob's retransmit engine re-sends it, unseen by his table.
    Resent(String),
}

/// bob's table on a lossy call's store once `copies` crossed his lane.
fn bob_after(copies: Vec<Copy>) -> DialogJudge {
    let store = LossStore::new(true, None);
    let judge = DialogJudge::harnessed("bob", Arc::new(Mutex::new(Vec::new())));
    judge.explain_losses(
        LossVantage::new(BOB.parse().unwrap(), store.clone()),
        store.ahead_of_final(),
    );
    let mut all = vec![Copy::Taken(sut_request("INVITE", 1)), Copy::Sent(bob_ok("INVITE", 1))];
    all.extend(copies);
    let mut queued: VecDeque<(String, Option<u64>)> = VecDeque::new();
    let arrive = |raw: &str| {
        store.received(&bob(), &Datagram::sniff(raw.as_bytes()), sut(), Fate::Delivered)
    };
    let read = |(raw, place): (String, Option<u64>)| {
        judge.sight(&parsed(&raw), Sender { addr: sut(), place });
    };
    let send = |raw: &str, fate| store.sent(&bob(), &Datagram::sniff(raw.as_bytes()), sut(), fate);
    for copy in all {
        match copy {
            Copy::Taken(raw) => {
                let place = arrive(&raw);
                read((raw, place));
            }
            Copy::Arrives(raw) => {
                let place = arrive(&raw);
                queued.push_back((raw, place));
            }
            Copy::Read => read(queued.pop_front().expect("a copy waiting")),
            Copy::Lost(raw) => {
                store.received(&bob(), &Datagram::sniff(raw.as_bytes()), sut(), Fate::Lost);
            }
            Copy::Sent(raw) => {
                judge.note_sent(&parsed(&raw));
                send(&raw, Fate::Delivered);
            }
            Copy::SentLost(raw) => {
                judge.note_sent(&parsed(&raw));
                send(&raw, Fate::Lost);
            }
            Copy::Resent(raw) => send(&raw, Fate::Delivered),
        }
    }
    judge
}

fn request(raw: &str) -> SipRequest {
    match parsed(raw) {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => unreachable!(),
    }
}

/// RFC 3261 §12.2.2, §17.1.2.2, §15.1.1, the store's facts read as the
/// table judges: the INFO numbered 2 lost, the UPDATE numbered 3 skips over
/// it, the INFO's re-send then goes backwards; the OPTIONS numbered 5, lost
/// before the BYE numbered 4 reached bob, comes again after it. Each is
/// explained by its own lost copy, the INFO and the OPTIONS refused with
/// their places: where bob's 500 to the INFO left, 6, and his 481 to the
/// OPTIONS, 11.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_stores_facts_explain_the_tables_verdicts_in_run() {
    let (info, update, options) =
        (sut_request("INFO", 2), sut_request("UPDATE", 3), sut_request("OPTIONS", 5));
    let bob = bob_after(vec![
        Copy::Lost(info.clone()),
        Copy::Taken(update.clone()),
        Copy::Sent(bob_ok("UPDATE", 3)),
        Copy::Taken(info.clone()),
        Copy::Sent(bob_answer("500 Server Internal Error", "INFO", 2)),
        Copy::Lost(options.clone()),
        Copy::Taken(sut_request("BYE", 4)),
        Copy::Sent(bob_ok("BYE", 4)),
        Copy::Taken(options.clone()),
        Copy::Sent(bob_answer("481 Call/Transaction Does Not Exist", "OPTIONS", 5)),
    ]);
    let verdict = |raw: &str| bob.verdict_for(&request(raw)).expect("a verdict");
    let skip = verdict(&update);
    assert!(matches!(skip.kind, VerdictKind::LossExplained { .. }), "{skip}");
    assert_eq!(skip.explained, Some(Explanation::Explained));
    let back = verdict(&info);
    assert!(matches!(back.kind, VerdictKind::LossExplained { .. }), "{back}");
    assert_eq!(back.explained, Some(Explanation::Explained));
    let crossed = verdict(&options);
    assert_eq!(crossed.kind, VerdictKind::Crossed { by: None, broke: None });
    assert_eq!(crossed.explained, Some(Explanation::Explained));
    let refused: Vec<_> =
        bob.loss_refusals().into_iter().map(|(v, _, placed)| (v.method, placed)).collect();
    assert_eq!(refused, [("INFO".to_string(), 6), ("OPTIONS".to_string(), 11)]);
    assert!(bob.gated().is_empty(), "no finding");
}

/// The same copies with nothing lost before them: the skip, the CSeq gone
/// backwards and the request on the ended dialog are findings.
#[test]
#[ignore = "slow lane: loadgen"]
fn with_no_copy_lost_the_tables_verdicts_stay_findings() {
    let (info, options) = (sut_request("INFO", 2), sut_request("OPTIONS", 5));
    let bob = bob_after(vec![
        Copy::Taken(sut_request("UPDATE", 3)),
        Copy::Sent(bob_ok("UPDATE", 3)),
        Copy::Taken(info),
        Copy::Taken(sut_request("BYE", 4)),
        Copy::Sent(bob_ok("BYE", 4)),
        Copy::Taken(options),
    ]);
    let rules: Vec<_> = bob.gated().into_iter().map(|r| r.verdict.rule()).collect();
    assert_eq!(rules, [DIALOG_CSEQ_SKIP, DIALOG_CSEQ_BACKWARDS, DIALOG_ENDED]);
    assert!(bob.loss_refusals().is_empty());
}

/// The verdict bob's table recorded on the SUT's request `raw`.
fn verdict_on(bob: &DialogJudge, raw: &str) -> (VerdictKind, Option<Explanation>) {
    let v = bob.verdict_for(&request(raw)).expect("a verdict");
    (v.kind, v.explained)
}

/// RFC 3261 §15.1.1: the SUT's BYE numbered 2, its first copy lost toward
/// bob at place 2, then its INFO numbered 3, first copy lost at 3; the BYE's
/// re-send arrives at 4 and ends the dialog, the INFO's re-send follows. The
/// SUT knew of the end from its BYE's first copy, before the INFO left: a
/// `dialog-ended` finding, no loss explaining it.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_request_sent_after_the_peers_bye_whose_first_copy_was_lost_is_a_finding() {
    let info = sut_request("INFO", 3);
    let bob = bob_after(vec![
        Copy::Lost(sut_request("BYE", 2)),
        Copy::Lost(info.clone()),
        Copy::Taken(sut_request("BYE", 2)),
        Copy::Sent(bob_ok("BYE", 2)),
        Copy::Taken(info.clone()),
    ]);
    assert_eq!(verdict_on(&bob, &info), (VerdictKind::Ended { by: None }, None));
    let rules: Vec<_> = bob.gated().into_iter().map(|r| r.verdict.rule()).collect();
    assert_eq!(rules, [DIALOG_ENDED]);
}

/// The same with the SUT's BYE delivered at place 2 and left in bob's queue
/// while the INFO's first copy is lost at 3: bob reads the BYE after that
/// loss, yet the end stands where the BYE arrived. A finding.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_peers_bye_dates_its_end_where_it_arrived_not_where_it_was_read() {
    let info = sut_request("INFO", 3);
    let bob = bob_after(vec![
        Copy::Arrives(sut_request("BYE", 2)),
        Copy::Lost(info.clone()),
        Copy::Read,
        Copy::Sent(bob_ok("BYE", 2)),
        Copy::Taken(info.clone()),
    ]);
    assert_eq!(verdict_on(&bob, &info), (VerdictKind::Ended { by: None }, None));
}

/// RFC 3261 §12.2.1.1, §12.2.2: the SUT's UPDATE numbered 3 arrives at
/// place 2 and waits in bob's queue; its INFO numbered 2, sent after it, is
/// lost at 3; bob reads the UPDATE at 4, then takes the INFO's re-send. The
/// higher request arrived before the loss: the CSeq gone backwards is a
/// finding (the skip over the lost INFO is explained).
#[test]
#[ignore = "slow lane: loadgen"]
fn a_cseq_gone_backwards_is_dated_against_the_higher_requests_arrival() {
    let info = sut_request("INFO", 2);
    let bob = bob_after(vec![
        Copy::Arrives(sut_request("UPDATE", 3)),
        Copy::Lost(info.clone()),
        Copy::Read,
        Copy::Sent(bob_ok("UPDATE", 3)),
        Copy::Taken(info.clone()),
    ]);
    let back = VerdictKind::CseqBackwards { cseq: 2, last: 3 };
    assert_eq!(verdict_on(&bob, &info), (back, None));
    let rules: Vec<_> = bob.gated().into_iter().map(|r| r.verdict.rule()).collect();
    assert_eq!(rules, [DIALOG_CSEQ_BACKWARDS]);
}

/// RFC 3261 §15.1.1 at the taker: bob's BYE numbered 1, its first copy lost
/// at place 2; the SUT's INFO numbered 2, first copy lost toward bob at 3;
/// bob's engine re-sends the BYE at 4, the SUT's 200 ends the dialog, the
/// INFO's re-send follows. The SUT took bob's BYE at its first delivered
/// copy, after the INFO left: explained.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_uas_own_bye_dates_its_end_at_its_first_delivered_copy() {
    let info = sut_request("INFO", 2);
    let bob = bob_after(vec![
        Copy::SentLost(bob_request("BYE", 1)),
        Copy::Lost(info.clone()),
        Copy::Resent(bob_request("BYE", 1)),
        Copy::Taken(sut_ok("BYE", 1)),
        Copy::Taken(info.clone()),
    ]);
    let crossed = VerdictKind::Crossed { by: None, broke: None };
    assert_eq!(verdict_on(&bob, &info), (crossed, Some(Explanation::Explained)));
    assert!(bob.gated().is_empty(), "no finding");
}

/// RFC 3261 §15.1.1 at the taker: bob's BYE numbered 1 leaves at place 2;
/// the SUT's INFO numbered 2, first copy lost toward bob at 3, may have left
/// before the BYE reached it, and the store can't tell. The INFO's re-send
/// fails the receive that meets it, and the end of the call excuses it.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_crossing_the_store_cannot_tell_of_fails_the_receive_only() {
    let info = sut_request("INFO", 2);
    let bob = bob_after(vec![
        Copy::Sent(bob_request("BYE", 1)),
        Copy::Lost(info.clone()),
        Copy::Taken(sut_ok("BYE", 1)),
        Copy::Taken(info.clone()),
    ]);
    let crossed = VerdictKind::Crossed { by: None, broke: None };
    assert_eq!(verdict_on(&bob, &info), (crossed, Some(Explanation::CannotTell)));
    assert!(bob.failure_for(&request(&info)).is_some(), "the receive fails");
    assert!(bob.gated().is_empty(), "no finding at the end of the call");
}
