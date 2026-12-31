//! A cut case whose two called legs, each on an endpoint of its own, are
//! claimed by arrival order in place of position claims no number binds: the
//! base generator's cut of a call from Alice through an element that dials
//! Bob, who answers 503, and then Carol, who answers
//! (`ts/corpus/test/cut/rerouted-through-element.ts`), replayed on a lane
//! that binds no number at all against a system that walks a route plan of
//! two routes, one to each callee's socket.

use super::*;

use pivot_schema::bundle::ArrivalClaim;

/// The generator's case directory of the call: its document, and its offers
/// and answers under `resources/`.
const CASE_DIR: &str = "tests/fixtures/rerouted-after-503-1";

/// The user the fixture's capture shows Bob dialled at.
const BOB_CAPTURED: &str = "+15555550101";

/// The user the fixture's capture shows Carol dialled at.
const CAROL_CAPTURED: &str = "+15555550102";

/// The re-routed call's document, its resources read from [`CASE_DIR`].
fn rerouted_case() -> Case {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CASE_DIR);
    read_case(&base_dir.join("rerouted-after-503-1.v3.json"), base_dir)
}

/// A system that walks the route plan the lane's directive states, Bob on
/// the scene's own socket and Carol on a third agent's.
async fn scene(name: &str) -> (B2buaScene, scenario_harness::Agent) {
    let scene =
        B2buaScene::with_b2bua(name, |bob_port| B2buaSut::route_api_call("127.0.0.1", bob_port))
            .await;
    let carol = scene.h.agent_auto("carol").await;
    (scene, carol)
}

/// The route of a plan to `agent`, its Request-URI user `user`.
fn route_to(agent: &scenario_harness::Agent, user: &str) -> serde_json::Value {
    let addr = agent.addr();
    serde_json::json!({
        "destination": { "host": addr.ip().to_string(), "port": addr.port() },
        "new_ruri": format!("sip:{user}@{addr}"),
    })
}

/// The fixture replayed on the demo lane binding no number, the system
/// dialling Bob at the user his capture shows and, once he fails, Carol at
/// `carol_user`.
async fn replay_binding_nothing(
    scene: &B2buaScene,
    carol: &scenario_harness::Agent,
    carol_user: &str,
) -> (Outcome, PathBuf) {
    let Case { document, base_dir } = rerouted_case();
    let ingress = scene.b2bua.addr;
    let composer = DemoComposer {
        ingress,
        domain: "pivot.invalid".into(),
        numbers: BTreeMap::new(),
        trunk: "1999999".into(),
    };
    let plan = serde_json::json!({
        "action": "route",
        "routes": [route_to(&scene.bob, BOB_CAPTURED), route_to(carol, carol_user)],
    });
    let config = RunConfig::new(DEMO_LANE, ClockMode::Virtual, ingress.to_string())
        .with_call_header("c1", "X-Api-Call", plan.to_string());
    let lane = Lane {
        agents: BTreeMap::from([
            ("uac1".to_string(), scene.alice.clone()),
            ("uas1".to_string(), scene.bob.clone()),
            ("uas2".to_string(), carol.clone()),
        ]),
        route_target: ingress,
        leg_route_targets: Default::default(),
        media: Booking::new("127.0.0.1", LANE_RTP_BASE),
        base_dir,
        composer: &composer,
        events: None,
        injector: None,
        tap: None,
        window: pivot_interpreter::Window::NONE,
        hangup: Default::default(),
        reader: Arc::new(sip_message::CustomParser::built()),
    };
    let dir = bundle_dir(&document.case.id);
    let sut = B2buaUnderTest(&scene.b2bua);
    let outcome = pivot_interpreter::replay(document, config, lane, &sut, &dir)
        .await
        .expect("the run replays and leaves its bundle");
    (outcome, dir)
}

/// The arrival claim of `leg`, on the callee identity `identity`, at the
/// captured user `captured`, dialled at `dialled`.
fn claimed(leg: &str, identity: &str, captured: &str, dialled: &str) -> ArrivalClaim {
    ArrivalClaim {
        leg: leg.into(),
        identity: identity.into(),
        captured: captured.into(),
        dialled: dialled.into(),
    }
}

/// The system dials each callee at the user the capture shows: Bob's 503 is
/// ACKed and never reaches Alice, Carol's answer does, the call passes and
/// ends, and the verdict states both claims, agreeing.
#[tokio::test(start_paused = true)]
async fn a_cut_call_re_routed_to_a_callee_on_another_endpoint_claims_each_leg_by_arrival() {
    let (scene, carol) = scene("pivot-rerouted-by-arrival").await;
    let (outcome, dir) = replay_binding_nothing(&scene, &carol, CAROL_CAPTURED).await;
    assert_bundle_is_complete(&outcome, &dir);
    assert_eq!(
        outcome.verdict.arrival_claims,
        vec![
            claimed("B", "called-0-0", BOB_CAPTURED, BOB_CAPTURED),
            claimed("C", "called-0-1", CAROL_CAPTURED, CAROL_CAPTURED),
        ]
    );
    let legs = outcome.recording.legs();
    assert!(
        legs["C"].iter().any(|m| m.dir == Dir::In && text(m).starts_with("BYE ")),
        "the call ended on Carol's leg: {:#?}",
        legs["C"]
    );
    assert!(
        !legs["A"].iter().any(|m| m.dir == Dir::In && text(m).starts_with("SIP/2.0 503")),
        "Bob's 503 reached Alice: {:#?}",
        legs["A"]
    );
    scene.finish().await;
}

/// The system dials Carol at another user: her leg still takes the call,
/// which completes, and the run fails on her leg alone, naming both users.
#[tokio::test(start_paused = true)]
async fn a_re_routed_callee_the_system_dials_at_another_user_fails_that_leg_alone() {
    let (scene, carol) = scene("pivot-rerouted-by-arrival-other-user").await;
    let (outcome, _dir) = replay_binding_nothing(&scene, &carol, "+15555550199").await;
    assert_eq!(
        outcome.verdict.failures,
        vec![Failure::DialledUserDiffers {
            leg: "C".into(),
            identity: "called-0-1".into(),
            captured: CAROL_CAPTURED.into(),
            dialled: "+15555550199".into(),
        }]
    );
    assert!(outcome.timing.settled_at_ms.is_some(), "the call ran to its end and settled");
    assert!(
        outcome.verdict.completed_steps.contains(&"s18".to_string()),
        "{:?}",
        outcome.verdict.completed_steps
    );
    scene.finish().await;
}
