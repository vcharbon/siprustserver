//! A load call's dialog judges read what the binder is told of a request
//! reaching the SUT ahead of its UA's own final ([`AheadOfFinal`]): a request
//! that reached the SUT behind that final drew a 2xx on a dialog gone, a
//! `dialog-ended-answered` finding of the call.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rfc_rules::loss::LossFacts;
use scenario_harness::dialogs::{
    AheadOfFinal, DialogEnd, Ending, LaneLosses, DIALOG_ENDED_ANSWERED,
};
use scenario_harness::AgentBinder;
use sip_message::generators::InDialogMethod;
use sip_message::SipRequest;

/// A call that lost nothing, its places stamped by the tables.
struct NoLoss;

impl LaneLosses for NoLoss {
    fn facts(&self) -> LossFacts {
        LossFacts::default()
    }

    fn stamp(&self) -> Option<u64> {
        Some(0)
    }

    fn end_known_at(&self, _: &SipRequest, _: DialogEnd) -> Option<u64> {
        None
    }

    fn higher_arrival(&self, _: SocketAddr, _: &SipRequest) -> Option<u64> {
        None
    }
}

/// bob rings alice's call, sends her an INFO on the early dialog and refuses
/// the call 487; alice answers the INFO 200. The binder is told the INFO
/// reached the SUT ahead of bob's own 487 when `info_first`, else behind it.
/// Returns the rule and the instant of each of the call's findings, read long
/// after it on a recording begun at 0, and when bob read the 200; his scripted
/// expect of it fails on a verdict.
async fn findings_when(info_first: bool) -> (Vec<(String, Option<u64>)>, u64) {
    let began = tokio::time::Instant::now();
    let binder = AgentBinder::fake(1, Duration::from_secs(5), true);
    let ahead = AheadOfFinal::new(move |answer, end| {
        let own_487 = matches!(end.ending, Ending::Final { status: 487, .. }) && !end.by_peer;
        (own_487 && answer.cseq().method().as_str() == "INFO").then_some(info_first)
    });
    binder.judge_losses(Arc::new(NoLoss), ahead);
    let alice = binder.agent("alice", "127.0.0.1:5060").await;
    let bob = binder.agent("bob", "127.0.0.1:5070").await;
    let mut call = alice.invite(&bob).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").send().await;
    call.expect(180).await;
    let mut bob_dialog = uas.dialog();
    let mut info = bob_dialog
        .send_request(InDialogMethod::Info)
        .try_send_with_request()
        .await
        .expect("the INFO leaves")
        .0;
    let mut at_alice = alice.receive("INFO").await;
    uas.respond(487, "Request Terminated").await;
    call.expect(487).await;
    uas.expect_ack().await;
    at_alice.respond(200, "OK").await;
    let answered = info.try_expect(200).await;
    assert_eq!(answered.is_ok(), info_first, "the scripted expect fails on the verdict");
    let read_at = u64::try_from(began.elapsed().as_millis()).unwrap();
    tokio::time::advance(Duration::from_secs(9)).await;
    let findings = binder.rfc_findings(&[]).findings;
    let of_dialogs = findings.into_iter().filter(|f| f.rule.starts_with("dialog-"));
    (of_dialogs.map(|f| (f.rule, f.at_ms)).collect(), read_at)
}

/// The INFO reached the SUT before the 487: alice took it on the live dialog
/// and her 200 is no finding. It reached it after: her 200 answers a dialog
/// gone, a finding dated as bob read it.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_a_request_that_reached_the_sut_behind_the_uas_final_is_a_finding() {
    assert!(findings_when(true).await.0.is_empty());
    let (findings, read_at) = findings_when(false).await;
    assert_eq!(findings, [(DIALOG_ENDED_ANSWERED.to_string(), Some(read_at))]);
}
