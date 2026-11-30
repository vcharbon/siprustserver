//! A cut case whose one called leg is claimed by arrival order in place of a
//! position claim no number binds: the base generator's cut of a call from
//! Alice to a numeric Bob through an element stated on its two addresses
//! (`through-element-numeric.v3.json`, the generator's output over
//! `ts/corpus/test/cut/through-element.ts`), replayed on a lane that binds no
//! number at all.

use super::*;

use pivot_schema::bundle::ArrivalClaim;

/// The user the fixture's capture shows its called side dialled at.
const CAPTURED: &str = "+15555550101";

/// A system honouring the lane's egress directive, at the harness's keepalive
/// cadence (30 s), which the fixture's 5 s call never reaches.
async fn scene(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob_port| B2buaSut::route_api_call("127.0.0.1", bob_port)).await
}

/// The fixture replayed on the demo lane binding no number, its call dialled at
/// `user` (the egress directive's destination user: the demo decision names no
/// user of its own).
async fn replay_binding_nothing(scene: &B2buaScene, user: &str) -> (Outcome, PathBuf) {
    let Case { document, base_dir } = fixture("through-element-numeric.v3.json");
    let ingress = scene.b2bua.addr;
    let composer = DemoComposer {
        ingress,
        domain: "pivot.invalid".into(),
        numbers: BTreeMap::new(),
        trunk: "1999999".into(),
    };
    let directive = serde_json::json!({
        "action": "route",
        "destination": { "host": "127.0.0.1", "port": BOB_PORT, "user": user },
    });
    let config = RunConfig::new(DEMO_LANE, ClockMode::Virtual, ingress.to_string())
        .with_call_header("c1", "X-Api-Call", directive.to_string());
    let lane = Lane {
        agents: BTreeMap::from([
            ("uac1".to_string(), scene.alice.clone()),
            ("uas1".to_string(), scene.bob.clone()),
        ]),
        route_target: ingress,
        media: Booking::new("127.0.0.1", LANE_RTP_BASE),
        base_dir,
        composer: &composer,
        events: None,
        injector: None,
        reader: Arc::new(sip_message::CustomParser::built()),
    };
    let dir = bundle_dir(&document.case.id);
    let sut = B2buaUnderTest(&scene.b2bua);
    let outcome = pivot_interpreter::replay(document, config, lane, &sut, &dir)
        .await
        .expect("the run replays and leaves its bundle");
    (outcome, dir)
}

/// The system dials the user the capture shows: the call passes, and the
/// verdict states the claim, agreeing.
#[tokio::test(start_paused = true)]
async fn a_cut_call_claimed_by_arrival_at_the_captured_user_passes_and_says_so() {
    let scene = scene("pivot-claimed-by-arrival").await;
    let (outcome, dir) = replay_binding_nothing(&scene, CAPTURED).await;
    assert_bundle_is_complete(&outcome, &dir);
    assert_eq!(
        outcome.verdict.arrival_claims,
        vec![ArrivalClaim {
            leg: "B".into(),
            identity: "called-0-0".into(),
            captured: CAPTURED.into(),
            dialled: CAPTURED.into(),
        }]
    );
    scene.finish().await;
}

/// The system dials another user: the called leg still takes the call, which
/// completes, and the run fails naming both users.
#[tokio::test(start_paused = true)]
async fn a_cut_call_the_system_dials_at_another_user_fails_naming_both() {
    let scene = scene("pivot-claimed-by-arrival-other-user").await;
    let (outcome, _dir) = replay_binding_nothing(&scene, "+15555550199").await;
    assert_eq!(
        outcome.verdict.failures,
        vec![Failure::DialledUserDiffers {
            leg: "B".into(),
            identity: "called-0-0".into(),
            captured: CAPTURED.into(),
            dialled: "+15555550199".into(),
        }]
    );
    assert!(outcome.timing.settled_at_ms.is_some(), "the call ran to its end and settled");
    assert!(
        outcome.verdict.completed_steps.contains(&"s14".to_string()),
        "{:?}",
        outcome.verdict.completed_steps
    );
    scene.finish().await;
}
