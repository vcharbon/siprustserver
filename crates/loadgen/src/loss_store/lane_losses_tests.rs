//! The store as the provider a load call's dialog table asks while it
//! judges: bob (UAS, `192.0.2.2:5070#bob`) takes the SUT's requests on the
//! dialog `S`/`B`, each copy told to the store before bob's table sights it,
//! as the mux tells its copy tap before it delivers.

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
    format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP {SUT};branch=z9hG4bK-{cseq}{method}\r\n\
         From: <sip:s@host>;tag=S\r\nTo: <sip:b@host>;tag=B\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:b@{BOB}>\r\nContent-Length: 0\r\n\r\n"
    )
}

/// One copy on bob's lane, as the mux meets it.
enum Copy {
    /// The SUT's copy reaches bob, then his table sights it.
    Taken(String),
    /// The loss model drops the SUT's copy on its way to bob.
    Lost(String),
    /// bob sends it, his table noting it as it leaves.
    Sent(String),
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
    for copy in all {
        match copy {
            Copy::Taken(raw) => {
                let d = Datagram::sniff(raw.as_bytes());
                let place = store.received(&bob(), &d, sut(), Fate::Delivered);
                judge.sight(&parsed(&raw), Sender { addr: sut(), place });
            }
            Copy::Lost(raw) => {
                store.received(&bob(), &Datagram::sniff(raw.as_bytes()), sut(), Fate::Lost);
            }
            Copy::Sent(raw) => {
                judge.note_sent(&parsed(&raw));
                store.sent(&bob(), &Datagram::sniff(raw.as_bytes()), sut(), Fate::Delivered);
            }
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
/// their places: the store's next as bob's table sighted each, after the
/// INFO's re-send took place 5 and the OPTIONS' copy taken place 9.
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
        Copy::Lost(options.clone()),
        Copy::Taken(sut_request("BYE", 4)),
        Copy::Sent(bob_ok("BYE", 4)),
        Copy::Taken(options.clone()),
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
    assert_eq!(refused, [("INFO".to_string(), 6), ("OPTIONS".to_string(), 10)]);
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
