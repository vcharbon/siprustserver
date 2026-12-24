//! A panic on the 100 of a new call, sent behind its creation write (ADR-0070,
//! ADR-0020 X6): the setup goes no further. Nothing is decided, counted or
//! dialled for a call that is ending, and the caller has her 503 in the time
//! of any panicked turn, whatever a routing decision would have taken.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse, ScriptedDecisionEngine,
};
use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::OFFER_SDP;
use tokio::time::Instant;

use crate::common::failover_scene::{assert_bare_503, ANSWERED_WITHIN};

/// How long a routing decision takes, past the caller's 503.
const DECIDED_IN: Duration = Duration::from_secs(4);

/// Routes as `inner` does, [`DECIDED_IN`] after it is asked, counting what it
/// is asked.
struct SlowCounted {
    inner: ScriptedDecisionEngine,
    asked: Arc<AtomicUsize>,
}

#[async_trait]
impl CallDecisionEngine for SlowCounted {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(DECIDED_IN).await;
        self.inner.new_call(req).await
    }
    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.inner.call_failure(req).await
    }
    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }
}

/// Panics on every rider.
struct RidersPanic;

impl TurnProbe for RidersPanic {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn rider_step(&self, _: &str, _: &str) -> Option<Hold> {
        panic!("probe: panic on a rider")
    }
}

#[tokio::test(start_paused = true)]
async fn a_panicked_first_provisional_ends_the_setup_there() {
    let asked = Arc::new(AtomicUsize::new(0));
    let s = B2buaScene::with_b2bua("panicked-first-provisional", |bob_port| {
        let inner = ScriptedDecisionEngine::route_all_to("127.0.0.1", bob_port);
        B2buaSut::builder(Arc::new(SlowCounted { inner, asked: asked.clone() }))
            .turn_probe(TurnProbes::new(Arc::new(RidersPanic)))
    })
    .await;
    s.b2bua.expect_handler_panics();
    let sent = Instant::now();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    assert!(sent.elapsed() <= ANSWERED_WITHIN, "at once: {:?}", sent.elapsed());

    s.h.advance(2 * DECIDED_IN).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    assert_eq!(asked.load(Ordering::SeqCst), 0, "no decision was asked");
    assert_eq!(s.b2bua.limiter_count().admitted, 0, "nothing was counted");
    assert!(s.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob was not dialled");
    let m = s.b2bua.metrics();
    let counted =
        (m.handler_panics_total(), m.reaper_verdicts_total(), s.b2bua.cdr_records().len());
    assert_eq!(counted, (1, 1, 1), "(panics, verdicts, CDRs)");
    let _ = s.finish().await;
}
