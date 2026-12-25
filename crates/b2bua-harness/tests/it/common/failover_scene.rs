//! A call whose first route, bob, fails over to carol: the scene of a turn
//! that fails on what ended bob's INVITE, or on the caller's CANCEL.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::{B2buaConfig, Cap};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua::limiter::LimiterEntry;
use b2bua::rules::ServiceDef;
use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::callflow::OFFER_SDP;
use scenario_harness::{Agent, ClientInvite, Inbound, ServerTxn, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::header::HeaderName;
use sip_message::SipResponse;

/// The port carol, the failover target, listens on.
pub const CAROL_PORT: u16 = 5071;

/// The Call-ID of alice's INVITE, which names her call on the B2BUA.
pub const CALL_ID: &str = "failover-scene@127.0.0.1";

/// The From tag of alice's INVITE.
pub const FROM_TAG: &str = "alice-tag";

/// The longest alice waits for her final after the event that ended bob's
/// INVITE: one T1 (RFC 3261 §17.1.1.1), above the two hops of a 486 in and
/// the 503 out, and below every timer of the call.
pub const ANSWERED_WITHIN: Duration = Duration::from_millis(500);

/// How long the scene runs on past the failed turn before it looks for a late
/// failover leg: past the teardown's `TerminatingTimeout` (32 s), which
/// forces terminal a call the teardown left waiting.
pub const PAST_THE_TEARDOWN: Duration = Duration::from_secs(33);

/// How long bob may ring before a call of [`FailoverScene::ringing_out`]
/// fails over to carol.
pub const NO_ANSWER: Duration = Duration::from_secs(20);

/// One hop of the simulated network.
pub const HOP: Duration = Duration::from_millis(SIMULATED_TRANSIT_DELAY_MS);

/// The first-response deadline of an initial INVITE (ADR-0044), at its
/// default: an INVITE nothing answered by then has a dead hop.
pub const FIRST_RESPONSE_DEADLINE: Duration = Duration::from_secs(5);

/// Routes to `bob_port`, ringing for `no_answer` at most, holding `trunk-a`, with a callback context, so a
/// failure consults the decision service; its answer fails over to carol,
/// holding `trunk-b`. Each consult answered counts on `consults`.
pub fn failover_routes(
    bob_port: u16,
    no_answer: Option<Duration>,
    consults: Arc<AtomicUsize>,
) -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = route_to("127.0.0.1", bob_port);
                r.callback_context = Some("ctx".into());
                r.no_answer_ms = no_answer.map(|d| d.as_millis() as i64);
                r.call_limiter = vec![LimiterEntry { id: "trunk-a".into(), limit: 10 }];
                NewCallResponse::Route(r)
            })
            .on_failure(move |_| {
                consults.fetch_add(1, Ordering::SeqCst);
                let mut r = route_to("127.0.0.1", CAROL_PORT);
                r.call_limiter = vec![LimiterEntry { id: "trunk-b".into(), limit: 10 }];
                CallTreatment::Route(r)
            })
            .build(),
    )
}

/// alice, bob and the B2BUA, routing over [`failover_routes`], with carol
/// bound at [`CAROL_PORT`].
pub struct FailoverScene {
    pub s: B2buaScene,
    pub carol: Agent,
    consults: Arc<AtomicUsize>,
}

impl FailoverScene {
    /// The scene of a B2BUA under `tune`.
    pub async fn start(name: &str, tune: impl FnOnce(&mut B2buaConfig) + 'static) -> Self {
        Self::serving(name, tune, Vec::new()).await
    }

    /// The scene of a B2BUA under `tune` running `services`.
    pub async fn serving(
        name: &str,
        tune: impl FnOnce(&mut B2buaConfig) + 'static,
        services: Vec<ServiceDef>,
    ) -> Self {
        Self::build(name, tune, services, None).await
    }

    /// The scene of a B2BUA under `tune` running `services`, bob ringing for
    /// [`NO_ANSWER`] at most.
    pub async fn ringing_out(
        name: &str,
        tune: impl FnOnce(&mut B2buaConfig) + 'static,
        services: Vec<ServiceDef>,
    ) -> Self {
        Self::build(name, tune, services, Some(NO_ANSWER)).await
    }

    async fn build(
        name: &str,
        tune: impl FnOnce(&mut B2buaConfig) + 'static,
        services: Vec<ServiceDef>,
        no_answer: Option<Duration>,
    ) -> Self {
        let consults = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&consults);
        let s = B2buaScene::with_b2bua(name, move |bob_port| {
            B2buaSut::builder(failover_routes(bob_port, no_answer, counted))
                .tune(tune)
                .services(services)
        })
        .await;
        let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
        Self { s, carol, consults }
    }

    /// The failure consults the decision service answered so far.
    pub fn consults(&self) -> usize {
        self.consults.load(Ordering::SeqCst)
    }

    /// Each cap that tripped so far, with its count.
    pub fn trips(&self) -> Vec<(Cap, u64)> {
        let m = self.s.b2bua.metrics();
        Cap::ALL.iter().map(|c| (*c, m.cap_trips_of(*c))).filter(|(_, n)| *n > 0).collect()
    }

    /// alice's INVITE, under [`CALL_ID`] and [`FROM_TAG`], relayed to bob:
    /// her call, and bob's transaction.
    pub async fn dial(&self) -> (ClientInvite, ServerTxn) {
        let s = &self.s;
        let invite = s.alice.invite(&s.bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER_SDP);
        let call = invite.through(s.b2bua.addr).send().await;
        (call, s.bob.receive("INVITE").await)
    }

    /// The B2BUA's live copy of alice's call, the image its next turn
    /// starts from, if it serves the call.
    pub fn live_call(&self) -> Option<call::Call> {
        self.s.b2bua.live_call(&call::derive_call_ref("w0", CALL_ID, FROM_TAG))
    }

    /// What reached bob since he was last read: a request's method or a
    /// response's status, `None` for nothing.
    pub async fn bob_drew(&self) -> Option<String> {
        self.s.bob.take_queued_inbound().await.map(|inbound| match inbound {
            Inbound::Request(txn) => txn.request().method().to_string(),
            Inbound::Response(resp) => resp.status().to_string(),
        })
    }

    /// The status of each final response queued to alice, her queue drained.
    pub async fn finals_queued_to_alice(&self) -> Vec<u16> {
        let mut finals = Vec::new();
        while let Some(inbound) = self.s.alice.take_queued_inbound().await {
            if let Inbound::Response(resp) = inbound {
                if resp.status() >= 200 {
                    finals.push(resp.status());
                }
            }
        }
        finals
    }
}

/// The stack's own 503: nothing says why.
pub fn assert_bare_503(resp: &SipResponse) {
    assert_eq!(resp.status(), 503);
    assert!(!resp.has(&HeaderName::Reason), "no Reason: {resp:?}");
    assert!(!resp.has(&HeaderName::Warning), "no Warning: {resp:?}");
}

/// The status of the non-2xx final `leg` retains for the INVITE it received,
/// `None` when it retains none.
pub fn retained_rejection_status(leg: &call::Leg) -> Option<u16> {
    let (datagram, _) = leg.invite_rejection()?.wire();
    let status_line = std::str::from_utf8(datagram).ok()?.lines().next()?;
    status_line.split(' ').nth(1)?.parse().ok()
}
