//! A call reads the values of the config generation it pinned at its
//! creation, end to end through one SUT.
//!
//!   alice ──▶ b2bua (w0) ──▶ bob
//!
//! The node's own configuration relays every header. Each generation the
//! source holds drops one header of its own from a relayed BYE, so the BYE bob
//! receives tells which generation the call's turn read; a generation inside
//! the trust domain tells it on the INVITE the call's creation dials. The
//! decision engine is handed the pin on every consult of a pinned call.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallOrigin, NewCallRequest,
    NewCallResponse, ScriptedDecisionEngine,
};
use b2bua::generation_source::ConfigGenerationSource;
use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::Dialog;
use sip_message::generators::{InDialogMethod, MessageClass, RelayPolicy};
use sip_message::header::HeaderName;
use sip_message::method::Method;
use sip_message::SipRequest;

const ONE: &str = "X-Generation-One";
const TWO: &str = "X-Generation-Two";
const PAI: &str = "P-Asserted-Identity";
const CALLER_PAI: &str = "<sip:+15550001@op.example>";
const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// A source holding a fixed set of generations, whose current one the test
/// switches.
struct Held {
    current: AtomicU64,
    held: Vec<(ConfigGenerationId, Arc<GenerationValues>)>,
}

impl Held {
    fn new(current: u64, held: Vec<(u64, GenerationValues)>) -> Self {
        let held = held.into_iter().map(|(id, v)| (ConfigGenerationId(id), Arc::new(v))).collect();
        Self { current: AtomicU64::new(current), held }
    }

    fn switch_to(&self, generation: u64) {
        self.current.store(generation, Ordering::Relaxed);
    }
}

impl ConfigGenerationSource for Held {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.current.load(Ordering::Relaxed))
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        self.held.iter().find(|(id, _)| *id == generation).map(|(_, values)| values.clone())
    }
}

/// The values of a generation that drops `header` from every relayed BYE.
fn dropping_from_bye(header: &str) -> GenerationValues {
    let policy =
        RelayPolicy::transparent().dropping(header, MessageClass::Request(Method::Bye), None);
    GenerationValues { relay_policy: policy, ..GenerationValues::default() }
}

fn req_lines(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

/// alice's BYE on `dialog`, stating both headers, as bob receives it: the
/// lines of [`ONE`], then those of [`TWO`].
async fn bye_seen_by_bob(s: &B2buaScene, dialog: &mut Dialog) -> [Vec<String>; 2] {
    let mut bye = dialog
        .send_request(InDialogMethod::Bye)
        .with_header(ONE, "one")
        .with_header(TWO, "two")
        .send()
        .await;
    let mut bob_bye = s.bob.receive("BYE").await;
    let seen = [req_lines(bob_bye.request(), ONE), req_lines(bob_bye.request(), TWO)];
    bob_bye.respond(200, "OK").await;
    bye.expect(200).await;
    seen
}

/// A call created under generation 1 keeps reading it once generation 2 is
/// current, and a call created then reads generation 2: neither reads the
/// node's own values, nor the other's.
#[tokio::test(start_paused = true)]
async fn each_call_reads_the_generation_it_pinned_after_the_current_one_changes() {
    let held = vec![(1, dropping_from_bye(ONE)), (2, dropping_from_bye(TWO))];
    let source = Arc::new(Held::new(1, held));
    let given = source.clone();
    let s = B2buaScene::with_b2bua("generation-values-pinned", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).generations(given)
    })
    .await;
    let mut created_under_one = s.establish().await;
    source.switch_to(2);
    let mut created_under_two = s.establish().await;

    let [one, two] = bye_seen_by_bob(&s, &mut created_under_one).await;
    assert_eq!(one, Vec::<String>::new(), "generation 1 drops {ONE}");
    assert_eq!(two, ["two"], "generation 1 relays {TWO}");
    let [one, two] = bye_seen_by_bob(&s, &mut created_under_two).await;
    assert_eq!(one, ["one"], "generation 2 relays {ONE}");
    assert_eq!(two, Vec::<String>::new(), "generation 2 drops {TWO}");
    let _report = s.finish().await;
}

/// What bob receives of alice's asserted identity on the INVITE dialled for
/// hers, which asks for privacy (RFC 3323 §5, RFC 3325 §7), on a SUT given
/// `source`; bob refuses the call busy.
async fn identity_on_the_dialled_invite(
    name: &str,
    source: Option<Arc<dyn ConfigGenerationSource>>,
) -> Vec<String> {
    let s = B2buaScene::with_b2bua(name, |bob| {
        let sut = B2buaSut::route_all_to("127.0.0.1", bob);
        match source {
            Some(source) => sut.generations(source),
            None => sut,
        }
    })
    .await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Privacy", "id")
        .with_header(PAI, CALLER_PAI)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    let seen = req_lines(uas.request(), PAI);
    uas.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    call.expect(486).await;
    let _report = s.finish().await;
    seen
}

/// The INVITE a call's creation dials reads the generation the call pinned:
/// a generation inside the trust domain relays the asserted identity, which
/// the node's own configuration, the privacy service, leaves behind.
#[tokio::test(start_paused = true)]
async fn the_dialled_invite_reads_the_generation_the_call_pinned() {
    let values = GenerationValues { privacy_service: false, ..GenerationValues::default() };
    let source: Arc<dyn ConfigGenerationSource> = Arc::new(Held::new(3, vec![(3, values)]));

    let pinned = identity_on_the_dialled_invite("generation-values-dialled", Some(source)).await;
    assert_eq!(pinned, [CALLER_PAI], "generation 3 relays the asserted identity");
    let own = identity_on_the_dialled_invite("generation-values-dialled-unpinned", None).await;
    assert_eq!(own, Vec::<String>::new(), "the node's own configuration leaves it behind");
}

/// A decision engine that routes every call to bob, asks about his failure
/// and relays it, and records the generation each consult names.
struct Recording {
    inner: ScriptedDecisionEngine,
    named: Mutex<Vec<(&'static str, Option<ConfigGenerationId>)>>,
}

impl Recording {
    fn routing_to(bob: u16) -> Self {
        let inner = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob);
                route.callback_context = Some("consult".into());
                CallTreatment::Route(route)
            })
            .on_failure(|_| CallTreatment::Relay { label: None })
            .build();
        Self { inner, named: Mutex::new(Vec::new()) }
    }

    fn named(&self) -> Vec<(&'static str, Option<ConfigGenerationId>)> {
        self.named.lock().unwrap().clone()
    }
}

#[async_trait]
impl CallDecisionEngine for Recording {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.named.lock().unwrap().push(("new_call", None));
        self.inner.new_call(req).await
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.named.lock().unwrap().push(("new_call_under", origin.generation));
        self.inner.new_call(req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.named.lock().unwrap().push(("call_failure", req.snapshot.generation));
        self.inner.call_failure(req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }
}

/// The consults of one call bob refuses busy, on a SUT given `source`.
async fn consults_of_a_refused_call(
    name: &str,
    source: Option<Arc<dyn ConfigGenerationSource>>,
) -> Vec<(&'static str, Option<ConfigGenerationId>)> {
    let engine = Arc::new(Mutex::new(None));
    let kept = engine.clone();
    let s = B2buaScene::with_b2bua(name, move |bob| {
        let recording = Arc::new(Recording::routing_to(bob));
        *kept.lock().unwrap() = Some(recording.clone());
        let sut = B2buaSut::builder(recording);
        match source {
            Some(source) => sut.generations(source),
            None => sut,
        }
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    call.expect(486).await;
    let _report = s.finish().await;
    let recording = engine.lock().unwrap().take().expect("the SUT was built");
    recording.named()
}

/// The new-call consult and the failure consult of a pinned call each name
/// its generation; those of a call on a node given no source name none.
#[tokio::test(start_paused = true)]
async fn the_decision_is_handed_the_generation_the_call_pinned() {
    let pinned = ConfigGenerationId(u64::MAX - 7);
    let source: Arc<dyn ConfigGenerationSource> =
        Arc::new(Held::new(pinned.0, vec![(pinned.0, GenerationValues::default())]));

    let named = consults_of_a_refused_call("generation-values-decision", Some(source)).await;
    assert_eq!(named, [("new_call_under", Some(pinned)), ("call_failure", Some(pinned))]);

    let named = consults_of_a_refused_call("generation-values-decision-unpinned", None).await;
    assert_eq!(named, [("new_call_under", None), ("call_failure", None)]);
}

/// The refusing service's parameter: the delay, from an attempt's start,
/// after which it refuses the call.
#[derive(Debug)]
struct RefuseAfterMs(i64);

mod refusing {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        ServiceSeed, Terminal, TimerDelay,
    };
    use b2bua::{define_service, sm_rule};
    use call::{TimerKey, TimerType};

    use super::RefuseAfterMs;

    const DEADLINE: TimerType = TimerType::service(REFUSING, "deadline");

    define_service! {
        id: "refusing",
        machine: REFUSING,
        states: RefusingState { Watching, Armed },
        init: |_call: &RuleCall| Some(ServiceSeed::new(RefusingState::Watching.label())),
        rules: [ arm_at_attempt(), refuse_at_deadline() ],
    }

    /// Arm the deadline the call's configuration states as its attempt
    /// starts; a configuration that states none arms nothing.
    fn arm_at_attempt() -> RuleDefinition {
        sm_rule! {
            id: "refusing-arm",
            machine: REFUSING,
            active: [ RefusingState::Watching ],
            transitions: [ RefusingState::Watching => RefusingState::Armed ],
            effects: [
                Effect::GuardTimer { timer: DEADLINE, scope: call::TimerScopeKind::Call, label: "arm the deadline" },
            ],
            matcher: Match::attempt_started(),
            handle: |ctx: &RuleContext| {
                let RefuseAfterMs(after) = ctx.config.service_params.get::<RefuseAfterMs>()?;
                Some(RuleHandleResult::new(vec![
                    RuleAction::arm(TimerKey::call(DEADLINE), TimerDelay::millis(*after)),
                    RuleAction::SetState { machine: REFUSING, to: RefusingState::Armed.label() },
                ]))
            },
        }
    }

    /// Refuse the call 480 at its deadline.
    fn refuse_at_deadline() -> RuleDefinition {
        sm_rule! {
            id: "refusing-fire",
            machine: REFUSING,
            active: [ RefusingState::Armed ],
            transitions: [ RefusingState::Armed => Terminal ],
            effects: [
                Effect::Respond { status: 480, label: "refused at the deadline" },
                Effect::LifecycleCommand { label: "terminate the call" },
            ],
            matcher: Match::timer().timer_type(DEADLINE),
            handle: |_ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::RespondToALeg {
                        status: 480,
                        reason: "Temporarily Unavailable".into(),
                        header_updates: vec![],
                        contacts: vec![],
                    },
                    RuleAction::BeginTermination {
                        reason: Some("refused".into()),
                        cause: call::TerminationCause::DecisionRelease,
                        by_leg: None,
                    },
                    RuleAction::ClearState { machine: REFUSING },
                ]))
            },
        }
    }
}

/// The rules the initial INVITE's turn closes with, its attempt's start
/// delivered, read the generation the call pinned: generation 1 asks the
/// refusing service to refuse the call 2 s into its attempt, which the
/// node's own values do not.
#[tokio::test(start_paused = true)]
async fn the_attempt_start_of_a_new_call_reads_the_generation_it_pinned() {
    let mut service_params = b2bua_sdk::ServiceParams::default();
    service_params.insert(RefuseAfterMs(2_000));
    let refusing = GenerationValues { service_params, ..GenerationValues::default() };
    let source = Arc::new(Held::new(1, vec![(1, refusing)]));
    let s = B2buaScene::with_b2bua("generation-values-attempt-start", move |bob| {
        let sut = B2buaSut::route_all_to("127.0.0.1", bob).generations(source);
        sut.services(vec![refusing::service_def()])
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    s.h.advance(std::time::Duration::from_secs(2)).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    call.expect(480).await;
    let _report = s.finish().await;
}

/// A re-route reads the generation the call pinned, not the one current when
/// it dials: a call created under generation 1, inside the trust domain, is
/// re-routed to bob once he refuses it busy, after generation 2, the privacy
/// service, became current; both INVITEs relay the caller's asserted identity.
#[tokio::test(start_paused = true)]
async fn a_reroute_dials_under_the_generation_the_call_pinned() {
    let trusted = GenerationValues { privacy_service: false, ..GenerationValues::default() };
    let source = Arc::new(Held::new(1, vec![(1, trusted), (2, GenerationValues::default())]));
    let given = source.clone();
    let s = B2buaScene::with_b2bua("generation-values-reroute", move |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob);
                route.callback_context = Some("reroute".into());
                CallTreatment::Route(route)
            })
            .on_failure(move |_| CallTreatment::Route(route_to("127.0.0.1", bob)))
            .build();
        B2buaSut::builder(Arc::new(engine)).generations(given)
    })
    .await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Privacy", "id")
        .with_header(PAI, CALLER_PAI)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut first = s.bob.receive("INVITE").await;
    assert_eq!(req_lines(first.request(), PAI), [CALLER_PAI], "the route under generation 1");
    source.switch_to(2);
    first.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;

    let mut rerouted = s.bob.receive("INVITE").await;
    assert_eq!(req_lines(rerouted.request(), PAI), [CALLER_PAI], "the re-route under 1");
    rerouted.respond(200, "OK").with_sdp(OFFER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}
