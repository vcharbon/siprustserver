//! This stack's own in-dialog request overtaken by a later one. A service
//! sends the callee an INFO of its own and the network loses its first copy;
//! the caller's in-dialog OPTIONS, relayed after it with the next CSeq,
//! reaches the callee first, and the INFO's retransmission (RFC 3261
//! §17.1.2.2) arrives with a CSeq gone backwards: the callee refuses it 500
//! (§12.2.2). The 500 says the INFO was never processed, so this stack sends
//! it once more under the dialog's next CSeq; so is the final NOTIFY of a
//! REFER's subscription. A 500 to an INFO no later request overtook, any
//! other refusal, a second 500, a 500 to a request a later one of its kind
//! left after, to the keepalive probe, or on a call going away stay the
//! answer.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut, ANSWER_SDP, B2BUA_PORT, OFFER_SDP};
use scenario_harness::agent::ServerTxn;
use scenario_harness::{Dialog, Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::header::SubscriptionState;
use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate};
use tokio::time::Instant;

/// The body of the service's INFO.
const PROBE_BODY: &str = "probe=1\r\n";
/// Its media type.
const PROBE_TYPE: &str = "application/x-probe";
/// How long past an exchange a scenario looks for a request it must not
/// see: clear of the fabric's transit, so no timer ties with it.
const LOOK: Duration = Duration::from_millis(300);
/// The wait of a request queued behind this stack's NOTIFY: 8·T1.
const NOTIFY_CAP: Duration = Duration::from_secs(4);

/// A service that answers the caller's MESSAGE itself and sends the callee
/// an INFO of its own carrying [`PROBE_BODY`].
pub(crate) mod probe {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use b2bua_sdk::model::Body;
    use call::Direction;

    fn send(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let callee = ctx.call.b_legs().first()?.leg_id.clone();
        let body = Body::own(super::PROBE_BODY.into(), Some(super::PROBE_TYPE.into()));
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::SendRequestToLeg {
                leg_id: callee,
                method: "INFO".into(),
                body: Some(body),
                headers: vec![],
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "probe-send",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("MESSAGE").direction(Direction::FromA),
            handle: send,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "probe", init, rules }
    }
}

/// One copy of a request the B2BUA sent: toward whom, the CSeq number it
/// carried and when it left.
#[derive(Clone, Copy)]
struct Sent {
    to: SocketAddr,
    cseq: u32,
    at: Instant,
}

/// Every copy of a request of one method the B2BUA sent, in send order.
type Sends = Arc<Mutex<Vec<Sent>>>;

/// A fabric that notes on `sends` each copy of a `method` request the B2BUA
/// sends and loses those whose place from 0 in that order `lose` holds;
/// every other datagram arrives.
fn noting_sends(sends: &Sends, method: &'static str, lose: &'static [usize]) -> SendFate {
    let b2bua: SocketAddr = format!("127.0.0.1:{B2BUA_PORT}").parse().unwrap();
    let sends = Arc::clone(sends);
    Arc::new(move |src, dst, raw| {
        if src != b2bua || sniff::req_method(raw).as_deref() != Some(method) {
            return Fate::Deliver;
        }
        let mut sent = sends.lock().unwrap();
        let cseq = sniff::cseq_number(raw).expect("a request states its CSeq");
        sent.push(Sent { to: dst, cseq, at: Instant::now() });
        if lose.contains(&(sent.len() - 1)) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// The CSeq numbers the noted copies toward `to` carried, in send order, a
/// run of copies of one number counted once.
fn numbers(sends: &Sends, to: SocketAddr) -> Vec<u32> {
    let mut numbers: Vec<u32> =
        sends.lock().unwrap().iter().filter(|s| s.to == to).map(|s| s.cseq).collect();
    numbers.dedup();
    numbers
}

/// When the first noted copy left.
fn first_sent_at(sends: &Sends) -> Instant {
    sends.lock().unwrap().first().expect("a copy left").at
}

/// The scene over a fabric noting the B2BUA's INFO copies, losing the first
/// with `lose_first`, the probe service running and no keepalive inside the
/// scenario.
async fn scene(name: &str, sends: &Sends, lose_first: bool) -> B2buaScene {
    let lose: &'static [usize] = if lose_first { &[0] } else { &[] };
    let h = Harness::with_transit_delay_and_send_fate(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        noting_sends(sends, "INFO", lose),
    );
    B2buaScene::on_harness(h, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .services(vec![probe::service_def()])
            .tune(|c| c.keepalive_interval_sec = 300)
    })
    .await
}

/// The caller's MESSAGE, which the service answers 200, sending its INFO.
async fn message(dialog: &mut Dialog) {
    dialog.send_request(InDialogMethod::Message).send().await.expect(200).await;
}

/// The caller's in-dialog OPTIONS, relayed to the callee, who answers it 200.
/// Returns the CSeq number the relayed copy carried.
async fn options_relayed(s: &B2buaScene, dialog: &mut Dialog) -> u32 {
    let mut options = dialog.send_request(InDialogMethod::Options).send().await;
    let mut relayed = s.bob.receive("OPTIONS").await;
    let cseq = relayed.request().cseq().seq();
    relayed.respond(200, "OK").await;
    options.expect(200).await;
    cseq
}

/// The service's INFO, refused 500 behind the overtaking OPTIONS.
struct Refused {
    dialog: Dialog,
    cseq: u32,
    branch: String,
    overtaker_cseq: u32,
}

/// The caller's MESSAGE draws the service's INFO, whose first copy is lost;
/// the caller's OPTIONS overtakes it, and the callee refuses the INFO's
/// retransmission 500 out of order.
async fn info_overtaken_and_refused(s: &B2buaScene) -> Refused {
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    let overtaker_cseq = options_relayed(s, &mut dialog).await;
    let mut info = s.bob.receive("INFO").await;
    let cseq = info.request().cseq().seq();
    let branch = info.request().top_via().branch().unwrap_or_default().to_string();
    assert!(cseq < overtaker_cseq, "the INFO arrives behind the OPTIONS");
    info.respond(500, "Server Internal Error").await;
    Refused { dialog, cseq, branch, overtaker_cseq }
}

/// The INFO refused 500 behind the overtaking OPTIONS is sent again under
/// the dialog's next CSeq, a new transaction carrying the same body, and the
/// callee takes it.
#[tokio::test(start_paused = true)]
async fn an_own_request_refused_500_behind_a_later_cseq_is_sent_again_under_the_next() {
    let sends = Sends::default();
    let s = scene("own-request-overtaken-resent", &sends, true).await;
    let mut refused = info_overtaken_and_refused(&s).await;

    let mut resent = s.bob.receive("INFO").await;
    let req = resent.request();
    let cseq = req.cseq().seq();
    assert_eq!(cseq, refused.overtaker_cseq + 1, "the CSeq after the overtaking OPTIONS's");
    assert_ne!(
        req.top_via().branch().unwrap_or_default(),
        refused.branch,
        "the resend is a new client transaction (RFC 3261 §17.1.3)"
    );
    assert_eq!(req.body().as_ref(), PROBE_BODY.as_bytes(), "the same INFO");
    resent.respond(200, "OK").await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![refused.cseq, cseq]);

    s.hangup(&mut refused.dialog).await;
    s.finish().await;
}

/// A second 500 is the answer, a later request of the dialog sent before it
/// too: the INFO is sent again once only.
#[tokio::test(start_paused = true)]
async fn an_own_request_is_sent_again_once_only() {
    let sends = Sends::default();
    let s = scene("own-request-overtaken-once", &sends, true).await;
    let mut refused = info_overtaken_and_refused(&s).await;

    let mut resent = s.bob.receive("INFO").await;
    let resent_cseq = resent.request().cseq().seq();
    let second_overtaker = options_relayed(&s, &mut refused.dialog).await;
    assert!(resent_cseq < second_overtaker, "a later request left before the resend's final");
    resent.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![refused.cseq, resent_cseq]);

    s.hangup(&mut refused.dialog).await;
    s.finish().await;
}

/// A 500 to an INFO no later request of the dialog overtook is the callee's
/// answer: nothing is sent again.
#[tokio::test(start_paused = true)]
async fn an_own_request_refused_500_with_no_later_cseq_is_not_sent_again() {
    let sends = Sends::default();
    let s = scene("own-request-refused-alone", &sends, false).await;
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    let mut info = s.bob.receive("INFO").await;
    let cseq = info.request().cseq().seq();
    info.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A refusal other than 500 is the callee's answer, a later request of the
/// dialog sent before it or not: nothing is sent again.
#[tokio::test(start_paused = true)]
async fn an_own_request_refused_otherwise_behind_a_later_cseq_is_not_sent_again() {
    let sends = Sends::default();
    let s = scene("own-request-refused-403", &sends, false).await;
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    let mut info = s.bob.receive("INFO").await;
    let cseq = info.request().cseq().seq();
    options_relayed(&s, &mut dialog).await;
    info.respond(403, "Forbidden").await;
    s.h.advance(LOOK).await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The service's first INFO loses its first copy and its second, sent
/// after it, reaches the callee and is taken: the first one's
/// retransmission, refused 500 behind the second, is not sent again to land
/// after it.
#[tokio::test(start_paused = true)]
async fn an_own_request_a_later_one_of_its_method_left_after_is_not_sent_again() {
    let sends = Sends::default();
    let s = scene("own-request-superseded", &sends, true).await;
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    message(&mut dialog).await;
    let mut later = s.bob.receive("INFO").await;
    let later_cseq = later.request().cseq().seq();
    later.respond(200, "OK").await;
    let mut first = s.bob.receive("INFO").await;
    let cseq = first.request().cseq().seq();
    assert!(cseq < later_cseq, "the first INFO arrives behind the second");
    first.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![cseq, later_cseq, cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The keepalive probe the callee holds while the caller's OPTIONS is
/// relayed past it, then refuses 500: any answer is what the probe asked,
/// and nothing is sent again.
#[tokio::test(start_paused = true)]
async fn the_keepalive_probe_refused_500_behind_a_later_cseq_is_not_sent_again() {
    let sends = Sends::default();
    let h = Harness::with_transit_delay_and_send_fate(
        "keepalive-overtaken",
        SIMULATED_TRANSIT_DELAY_MS,
        noting_sends(&sends, "OPTIONS", &[]),
    );
    let s =
        B2buaScene::on_harness(h, |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port)).await;
    let mut dialog = s.establish().await;
    s.h.advance(Duration::from_secs(30)).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    let mut probe = s.bob.receive("OPTIONS").await;
    let cseq = probe.request().cseq().seq();
    let overtaker_cseq = options_relayed(&s, &mut dialog).await;
    assert!(cseq < overtaker_cseq, "the caller's OPTIONS left after the probe");
    probe.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    let highest = numbers(&sends, s.bob.addr()).into_iter().max();
    assert_eq!(highest, Some(overtaker_cseq), "no OPTIONS numbered past the caller's");

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The scene over a fabric noting the B2BUA's NOTIFY copies and losing
/// those whose place from 0 `lose` holds, the call up, and the callee's
/// REFER accepted for an authorization that refuses it 403. Returns the
/// caller's dialog.
async fn refer_refused(name: &str, sends: &Sends, lose: &'static [usize]) -> (B2buaScene, Dialog) {
    let h = Harness::with_transit_delay_and_send_fate(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        noting_sends(sends, "NOTIFY", lose),
    );
    let s = B2buaScene::on_harness(h, |bob_port| {
        B2buaSut::route_all_with_refer("127.0.0.1", bob_port)
            .tune(|c| c.keepalive_interval_sec = 300)
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut transferor = uas.dialog();
    let mut refer = transferor
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", "<sip:carol@example.com>")
        .with_header("X-Api-Call", r#"{"refer_key":"refer-reject-403"}"#)
        .send()
        .await;
    refer.expect(202).await;
    (s, dialog)
}

/// The `Subscription-State` token of the NOTIFY `txn` holds, and whether its
/// sipfrag reports the authorization's 403.
fn report(txn: &ServerTxn) -> (String, bool) {
    let req = txn.request();
    let state = req.header::<SubscriptionState>().expect("a Subscription-State").unwrap();
    (state.token().to_string(), String::from_utf8_lossy(req.body()).contains("SIP/2.0 403"))
}

/// The REFER's final NOTIFY, whose first copy is lost, is refused 500
/// behind the caller's OPTIONS and leaves again under the dialog's next
/// CSeq, reporting the same refusal.
#[tokio::test(start_paused = true)]
async fn an_own_notify_refused_500_behind_a_later_cseq_is_sent_again_under_the_next() {
    let sends = Sends::default();
    let (s, mut dialog) = refer_refused("own-notify-overtaken-resent", &sends, &[1]).await;
    s.bob.receive("NOTIFY").await.respond(200, "OK").await;
    settle_until(|| sends.lock().unwrap().len() == 2).await;
    let overtaker_cseq = options_relayed(&s, &mut dialog).await;
    let mut refused = s.bob.receive("NOTIFY").await;
    let cseq = refused.request().cseq().seq();
    assert!(cseq < overtaker_cseq, "the NOTIFY arrives behind the OPTIONS");
    refused.respond(500, "Server Internal Error").await;

    let mut resent = s.bob.receive("NOTIFY").await;
    let resent_cseq = resent.request().cseq().seq();
    assert_eq!(resent_cseq, overtaker_cseq + 1, "the CSeq after the overtaking OPTIONS's");
    assert_eq!(report(&resent), ("terminated".into(), true), "the same final report");
    resent.respond(200, "OK").await;
    assert_eq!(numbers(&sends, s.bob.addr())[1..], [cseq, resent_cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The REFER's first NOTIFY, whose first copy is lost, refused 500 behind
/// the caller's OPTIONS while the final one waits behind it, and left again
/// under the dialog's next CSeq. Returns the caller's dialog, the refused
/// NOTIFY's number, and the resend.
async fn first_notify_resent(s: &B2buaScene, mut dialog: Dialog) -> (Dialog, u32, ServerTxn) {
    let overtaker_cseq = options_relayed(s, &mut dialog).await;
    let mut refused = s.bob.receive("NOTIFY").await;
    let cseq = refused.request().cseq().seq();
    assert!(cseq < overtaker_cseq, "the NOTIFY arrives behind the OPTIONS");
    refused.respond(500, "Server Internal Error").await;

    let resent = s.bob.receive("NOTIFY").await;
    let resent_cseq = resent.request().cseq().seq();
    assert_eq!(resent_cseq, overtaker_cseq + 1, "the CSeq after the overtaking OPTIONS's");
    assert_eq!(report(&resent), ("active".into(), false), "the first report again");
    (dialog, cseq, resent)
}

/// The final NOTIFY waiting behind a resent one leaves on the resend's
/// final, numbered after it, well before the wait the first copy began
/// would end.
#[tokio::test(start_paused = true)]
async fn an_own_notify_sent_again_keeps_the_notify_queued_behind_it_waiting() {
    let sends = Sends::default();
    let (s, dialog) = refer_refused("own-notify-overtaken-queue", &sends, &[0]).await;
    let (mut dialog, cseq, mut resent) = first_notify_resent(&s, dialog).await;
    let resent_cseq = resent.request().cseq().seq();
    let bob = s.bob.addr();
    assert_eq!(numbers(&sends, bob), vec![cseq, resent_cseq], "the final NOTIFY still waits");
    resent.respond(200, "OK").await;
    s.h.advance(LOOK).await;
    assert!(Instant::now() < first_sent_at(&sends) + NOTIFY_CAP);
    assert_eq!(numbers(&sends, bob), vec![cseq, resent_cseq, resent_cseq + 1], "on the final");

    let mut last = s.bob.receive("NOTIFY").await;
    assert_eq!(report(&last), ("terminated".into(), true), "the final report");
    last.respond(200, "OK").await;

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The wait behind a resent NOTIFY begins when the resend leaves: past the
/// cap of the wait the first copy began, the final NOTIFY still waits.
#[tokio::test(start_paused = true)]
async fn the_wait_behind_a_resent_notify_begins_with_the_resend() {
    let sends = Sends::default();
    let (s, dialog) = refer_refused("own-notify-overtaken-wait", &sends, &[0]).await;
    let (mut dialog, cseq, mut resent) = first_notify_resent(&s, dialog).await;
    let resent_cseq = resent.request().cseq().seq();
    let past_first_cap = first_sent_at(&sends) + NOTIFY_CAP + LOOK;
    s.h.advance(past_first_cap - Instant::now()).await;
    let bob = s.bob.addr();
    assert_eq!(numbers(&sends, bob), vec![cseq, resent_cseq], "the final NOTIFY still waits");
    resent.respond(200, "OK").await;

    let mut last = s.bob.receive("NOTIFY").await;
    assert_eq!(last.request().cseq().seq(), resent_cseq + 1, "numbered after the resend");
    assert_eq!(report(&last), ("terminated".into(), true), "the final report");
    last.respond(200, "OK").await;

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The REFER's first NOTIFY loses its first four copies: the wait's cap
/// releases the final one, which the callee takes, and the first one's next
/// copy, refused 500 behind it, is not sent again to land after the final
/// report.
#[tokio::test(start_paused = true)]
async fn an_own_notify_a_later_report_left_after_is_not_sent_again() {
    let sends = Sends::default();
    let (s, mut dialog) = refer_refused("own-notify-superseded", &sends, &[0, 1, 2, 3]).await;
    let mut last = s.bob.receive("NOTIFY").await;
    let last_cseq = last.request().cseq().seq();
    assert_eq!(report(&last), ("terminated".into(), true), "the cap released the final report");
    last.respond(200, "OK").await;
    let mut first = s.bob.receive("NOTIFY").await;
    let cseq = first.request().cseq().seq();
    assert_eq!(report(&first), ("active".into(), false), "the first report's next copy");
    first.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    assert_eq!(numbers(&sends, s.bob.addr()), vec![cseq, last_cseq, cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The caller hangs up while the REFER's first NOTIFY, whose first two
/// copies are lost, waits for its final, the callee's BYE queued behind the
/// final NOTIFY; the first one, refused 500 behind the caller's OPTIONS, is
/// not sent again on the call going away: the final report leaves next,
/// then the BYE.
#[tokio::test(start_paused = true)]
async fn an_own_request_on_a_call_going_away_is_not_sent_again() {
    let sends = Sends::default();
    let (s, mut dialog) = refer_refused("own-notify-going-away", &sends, &[0, 1]).await;
    let overtaker_cseq = options_relayed(&s, &mut dialog).await;
    let mut bye = dialog.bye().await;
    bye.expect(200).await;
    let mut refused = s.bob.receive("NOTIFY").await;
    let cseq = refused.request().cseq().seq();
    assert!(cseq < overtaker_cseq, "the NOTIFY arrives behind the OPTIONS");
    refused.respond(500, "Server Internal Error").await;
    s.h.advance(LOOK).await;
    let bob = s.bob.addr();
    assert_eq!(numbers(&sends, bob), vec![cseq, overtaker_cseq + 1], "on the 500, next CSeq");

    let mut last = s.bob.receive("NOTIFY").await;
    assert_eq!(report(&last), ("terminated".into(), true), "the final report, not the first");
    last.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(numbers(&sends, bob), vec![cseq, overtaker_cseq + 1]);

    s.finish().await;
}
