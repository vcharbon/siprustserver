//! The ring deadline of a callee whose early media answered the caller. His
//! 183 stating `P-Early-Media` was promoted to a 200 toward her, he rings on
//! and never answers. The deadline ends his attempt as his refusal then
//! would: he is CANCELled (RFC 3261 §9.1), she is BYEd stating why (RFC 3326),
//! and no failover is consulted, for she already holds her answer.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use call::CdrEventType;
use scenario_harness::Harness;
use sip_message::header::{ParamValue, Reason};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";

const RING: Duration = Duration::from_secs(20);
/// Past every hop of what the deadline sends.
const SETTLED: Duration = Duration::from_millis(100);

/// The `cause` a request's SIP Reason states (RFC 3326 §2).
fn reason_cause(req: &sip_message::SipRequest) -> Option<String> {
    let reasons = req.list::<Reason>().expect("readable Reason");
    let reason = sip_message::header::reason_for(&reasons, "SIP")?;
    Some(reason.param("cause").and_then(ParamValue::as_str)?.to_string())
}

/// Bob's promoted early media outlives [`RING`] on a route stating
/// `callback_context`.
async fn the_promoted_callee_never_answers(name: &str, callback_context: Option<&'static str>) {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let consults = Arc::new(AtomicUsize::new(0));
    let (b, consulted) = (bob.addr(), consults.clone());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let strategy = RelayFirst18xStrategy::PromotePemTo200;
            let mut r = route_to_with_18x(&b.ip().to_string(), b.port(), strategy);
            r.no_answer_ms = Some(RING.as_millis() as i64);
            r.callback_context = callback_context.map(str::to_string);
            NewCallResponse::Route(r)
        })
        .on_failure(move |_req| {
            consulted.fetch_add(1, Ordering::SeqCst);
            CallTreatment::Relay { label: None }
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let _dialog = call.ack().await;

    h.advance(RING + SETTLED).await;
    let cancel = bob.try_receive_tolerating("CANCEL", &[]).await;
    cancel.expect("bob is CANCELled at his ring deadline").respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    let mut bye = alice.receive("BYE").await;
    assert_eq!(reason_cause(bye.request()).as_deref(), Some("480"), "her BYE states why");
    bye.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(consults.load(Ordering::SeqCst), 0, "no failover is consulted");
    let records = b2bua.cdr_records();
    let timeouts: Vec<&str> = records
        .iter()
        .flat_map(|r| &r.events)
        .filter(|e| e.event_type == CdrEventType::Timeout)
        .map(|e| e.leg_id.as_str())
        .collect();
    assert_eq!(timeouts, vec!["b-1"], "the CDR states bob's deadline once");
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_ring_deadline_of_a_promoted_callee_ends_the_call() {
    the_promoted_callee_never_answers("promote-pem-ring-deadline", None).await;
}

/// The same on a failover-capable route.
#[tokio::test(start_paused = true)]
async fn the_ring_deadline_of_a_promoted_callee_consults_no_failover() {
    the_promoted_callee_never_answers("promote-pem-ring-deadline-failover", Some("ctx-failover"))
        .await;
}
