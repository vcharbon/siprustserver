//! This stack's own in-dialog request overtaken by a later one. A service
//! sends the callee an INFO of its own and the network loses its first copy;
//! the caller's in-dialog OPTIONS, relayed after it with the next CSeq,
//! reaches the callee first, and the INFO's retransmission (RFC 3261
//! §17.1.2.2) arrives with a CSeq gone backwards: the callee refuses it 500
//! (§12.2.2). The 500 says the INFO was never processed, so this stack sends
//! it once more under the dialog's next CSeq. A 500 to an INFO no later
//! request overtook, any other refusal, and a second 500 stay the answer.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua_harness::{B2buaScene, B2buaSut, B2BUA_PORT};
use scenario_harness::{Dialog, Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate};

/// The body of the service's INFO.
const PROBE_BODY: &str = "probe=1\r\n";
/// Its media type.
const PROBE_TYPE: &str = "application/x-probe";

/// A service that answers the caller's MESSAGE itself and sends the callee
/// an INFO of its own carrying [`PROBE_BODY`].
mod probe {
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

/// The CSeq number of every copy of an INFO the B2BUA sent, in send order.
type InfoSends = Arc<Mutex<Vec<u32>>>;

/// A fabric that notes each INFO copy the B2BUA sends on `sends` and, with
/// `lose_first`, loses the first of them; every other datagram arrives.
fn noting_info_sends(sends: &InfoSends, lose_first: bool) -> SendFate {
    let b2bua: SocketAddr = format!("127.0.0.1:{B2BUA_PORT}").parse().unwrap();
    let sends = Arc::clone(sends);
    let lost = AtomicBool::new(!lose_first);
    Arc::new(move |src, _dst, raw| {
        if src != b2bua || sniff::req_method(raw).as_deref() != Some("INFO") {
            return Fate::Deliver;
        }
        sends.lock().unwrap().push(sniff::cseq_number(raw).expect("an INFO states its CSeq"));
        if lost.swap(true, Ordering::SeqCst) {
            Fate::Deliver
        } else {
            Fate::Lose
        }
    })
}

/// The distinct CSeq numbers the B2BUA's INFO copies carried, in send order.
fn info_numbers(sends: &InfoSends) -> Vec<u32> {
    let mut numbers = sends.lock().unwrap().clone();
    numbers.dedup();
    numbers
}

/// The scene over a fabric noting the B2BUA's INFO copies, the probe service
/// running and no keepalive inside the scenario.
async fn scene(name: &str, sends: &InfoSends, lose_first: bool) -> B2buaScene {
    let h = Harness::with_transit_delay_and_send_fate(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        noting_info_sends(sends, lose_first),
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
    let sends = InfoSends::default();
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
    assert_eq!(info_numbers(&sends), vec![refused.cseq, cseq]);

    s.hangup(&mut refused.dialog).await;
    s.finish().await;
}

/// A second 500 is the answer: the INFO is sent again once only.
#[tokio::test(start_paused = true)]
async fn an_own_request_is_sent_again_once_only() {
    let sends = InfoSends::default();
    let s = scene("own-request-overtaken-once", &sends, true).await;
    let mut refused = info_overtaken_and_refused(&s).await;

    s.bob.receive("INFO").await.respond(500, "Server Internal Error").await;
    s.h.advance(Duration::from_millis(100)).await;
    let resent = refused.overtaker_cseq + 1;
    assert_eq!(info_numbers(&sends), vec![refused.cseq, resent]);

    s.hangup(&mut refused.dialog).await;
    s.finish().await;
}

/// A 500 to an INFO no later request of the dialog overtook is the callee's
/// answer: nothing is sent again.
#[tokio::test(start_paused = true)]
async fn an_own_request_refused_500_with_no_later_cseq_is_not_sent_again() {
    let sends = InfoSends::default();
    let s = scene("own-request-refused-alone", &sends, false).await;
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    let mut info = s.bob.receive("INFO").await;
    let cseq = info.request().cseq().seq();
    info.respond(500, "Server Internal Error").await;
    s.h.advance(Duration::from_millis(100)).await;
    assert_eq!(info_numbers(&sends), vec![cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A refusal other than 500 is the callee's answer, a later request of the
/// dialog sent before it or not: nothing is sent again.
#[tokio::test(start_paused = true)]
async fn an_own_request_refused_otherwise_behind_a_later_cseq_is_not_sent_again() {
    let sends = InfoSends::default();
    let s = scene("own-request-refused-403", &sends, false).await;
    let mut dialog = s.establish().await;
    message(&mut dialog).await;
    let mut info = s.bob.receive("INFO").await;
    let cseq = info.request().cseq().seq();
    options_relayed(&s, &mut dialog).await;
    info.respond(403, "Forbidden").await;
    s.h.advance(Duration::from_millis(100)).await;
    assert_eq!(info_numbers(&sends), vec![cseq]);

    s.hangup(&mut dialog).await;
    s.finish().await;
}
