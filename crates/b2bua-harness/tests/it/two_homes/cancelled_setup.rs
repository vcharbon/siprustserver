//! A caller's CANCEL during her call's decision, then an INVITE another
//! party forges on her identity: her Call-ID, From-tag and CSeq on a branch
//! of its own (RFC 3261 §8.2.2.2). On the other home it is refused 500 as an
//! identity in use, on her own home 482 as a merged request; either way it
//! leaves her CANCEL standing, so the decision landing after it dials no one
//! (RFC 3261 §9.2).

use std::sync::Arc;
use std::time::Duration;

use super::OFFER_SDP;
use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, NewCallOrigin,
    NewCallRequest, NewCallResponse,
};
use b2bua_harness::home_leaks::HomeLeaks;
use b2bua_harness::{settle_until, stated_by_response, B2buaSut, HomeRoutes};
use scenario_harness::{Agent, Harness};
use sip_message::{SipMessage, SipResponse};

use super::{home, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

/// How long the decision takes: far past the caller's CANCEL.
const DECISION_DELAY: Duration = Duration::from_secs(5);

/// A decision engine whose new-call decision lands [`DECISION_DELAY`] after
/// its consult; every other consult is its inner engine's at once.
struct Delayed(HomeRoutes);

#[async_trait]
impl CallDecisionEngine for Delayed {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        tokio::time::sleep(DECISION_DELAY).await;
        self.0.new_call(req).await
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        tokio::time::sleep(DECISION_DELAY).await;
        self.0.new_call_under(origin, req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.0.call_failure(req).await
    }

    async fn call_failure_under(
        &self,
        origin: NewCallOrigin,
        invite: NewCallRequest,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.0.call_failure_under(origin, invite, req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.0.call_refer(req).await
    }

    async fn call_release(
        &self,
        req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        self.0.call_release(req).await
    }
}

/// The ACK of the non-2xx final `answer` to the INVITE `invite`, sent as
/// written (RFC 3261 §17.1.1.3).
fn ack_of(invite: &str, answer: &SipResponse) -> Vec<u8> {
    let line = |name: &str| {
        invite.lines().find(|l| l.starts_with(name)).expect("a line of the INVITE").to_string()
    };
    let target = invite.lines().next().and_then(|l| l.split(' ').nth(1)).expect("a Request-URI");
    format!(
        "ACK {target} SIP/2.0\r\n{via}\r\nMax-Forwards: 70\r\n{from}\r\nTo: {to}\r\n{call_id}\r\n\
         CSeq: {cseq} ACK\r\nContent-Length: 0\r\n\r\n",
        via = line("Via:"),
        from = line("From:"),
        to = stated_by_response(answer, "To").expect("the final's To"),
        call_id = line("Call-ID:"),
        cseq = answer.cseq().seq(),
    )
    .into_bytes()
}

/// The finals queued at `forger`; a request queued there fails the test.
async fn finals(forger: &Agent) -> Vec<SipResponse> {
    let mut finals = Vec::new();
    while let Some(message) = forger.take_queued().await {
        match message {
            SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
            SipMessage::Response(_) => {}
            SipMessage::Request(req) => panic!("the forger got a {} request", req.method()),
        }
    }
    finals
}

/// alice calls bob, dialled on the south home; she CANCELs while the
/// decision runs; the forger, at `forger_at`, sends `to_home` an INVITE on
/// her identity and ACKs its final; then the decision lands. The forger's
/// final's status; bob is never dialled, and the call is reaped whole.
async fn forged_after_cancel(name: &str, forger_at: &str, to_home: &str) -> u16 {
    let h = Harness::of_unnamed_peers(name, super::COPY_FROM_ANOTHER);
    let alice = h.agent("alice", "192.0.2.1:5060").await;
    let bob = h.agent("bob", "198.51.100.1:5060").await;
    let forger = h.agent("forger", forger_at).await;
    let engine = Arc::new(Delayed(HomeRoutes::new(NORTH).route(NORTH, bob.addr(), SOUTH)));
    let sut = B2buaSut::builder(engine)
        .first_home(NORTH)
        .with_home(SOUTH, HOME_SOUTH)
        .tune(|c| c.call_control_timeout_ms = 20_000)
        .start(&h, "b2bua", HOME_NORTH)
        .await;
    let mut call = alice.invite(&bob).with_sdp(OFFER_SDP).through(sut.addr).send().await;
    h.advance(Duration::from_millis(500)).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    let forged = String::from_utf8_lossy(call.wire())
        .replacen(&alice.addr().to_string(), &forger.addr().to_string(), 1)
        .replacen("branch=z9hG4bK", "branch=z9hG4bKforged", 1);
    let to_home = home(to_home);
    forger.try_send_datagram(forged.as_bytes(), to_home).await.expect("the forged INVITE leaves");
    h.advance(DECISION_DELAY + Duration::from_secs(1)).await;
    let finals = finals(&forger).await;
    assert_eq!(finals.len(), 1, "the forged INVITE gets one final");
    forger.try_send_datagram(&ack_of(&forged, &finals[0]), to_home).await.expect("its ACK leaves");
    h.advance(Duration::from_millis(10)).await;
    assert!(
        bob.try_receive_tolerating("INVITE", &[]).await.is_none(),
        "a callee whose caller CANCELed is never dialled"
    );
    assert_eq!(sut.metrics().decision_dropped_cancelled_total(), 1, "the decision is dropped");
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    let (mut north, mut south) = (vec![alice.addr()], vec![bob.addr()]);
    if to_home == home(HOME_SOUTH) {
        south.push(forger.addr());
    } else {
        north.push(forger.addr());
    }
    HomeLeaks::new()
        .network(NORTH, home(HOME_NORTH), &north)
        .network(SOUTH, home(HOME_SOUTH), &south)
        .assert_clean(&h.snapshot_report());
    h.finish().await;
    finals[0].status()
}

/// The forger on the south network sends the south home, where no leg of
/// alice's call lives: 500 as an identity in use, and her CANCEL stands.
#[tokio::test(start_paused = true)]
async fn an_identity_refused_on_the_other_home_leaves_the_callers_cancel_standing() {
    let status = forged_after_cancel(
        "two-homes-cancelled-setup-other-home",
        "198.51.100.2:5060",
        HOME_SOUTH,
    )
    .await;
    assert_eq!(status, 500, "refused as an identity in use");
}

/// The forger on the north network sends the north home, alice's: 482 as a
/// request merged with hers, and her CANCEL stands.
#[tokio::test(start_paused = true)]
async fn a_merged_copy_on_the_callers_home_leaves_her_cancel_standing() {
    let status =
        forged_after_cancel("two-homes-cancelled-setup-same-home", "192.0.2.2:5060", HOME_NORTH)
            .await;
    assert_eq!(status, 482, "merged with alice's INVITE");
}
