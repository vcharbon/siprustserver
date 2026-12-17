//! The PRACK a system sends of its own (RFC 3262 §4) while the callee leg
//! waits on a CANCEL: an arrival the document never scripts, so it charges no
//! step waiting on another method.

use super::forks::reliable_provisional_scene;
use super::*;

/// The cancel race with the callee's `180` sent reliably (RFC 3262 §3), to a
/// caller that offered 100rel, against a system that PRACKs it on its own.
/// `scripted_prack` adds an expect of that PRACK on leg B behind the CANCEL's.
fn reliable_ring_then_cancel(id: &str, scripted_prack: bool) -> Case {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let text = std::fs::read_to_string(base_dir.join("cancel-race.v3.json")).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["case"]["id"] = id.into();
    let flow = doc["flow"].as_array_mut().unwrap();
    let at = |flow: &[serde_json::Value], id: &str| {
        flow.iter().position(|s| s["id"] == id).expect("the step is in the race")
    };
    let s1 = at(flow, "s1");
    flow[s1]["msg"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "Supported", "value": "100rel"}));
    let s4 = at(flow, "s4");
    flow[s4]["msg"]["headers"] = serde_json::json!([
        {"name": "Require", "value": "100rel"},
        {"name": "RSeq", "value": "1"}
    ]);
    if scripted_prack {
        let s7 = at(flow, "s7");
        let prack = serde_json::json!({
            "check": "record",
            "delay": {"compressible": true, "from": "step:s4", "ms": 0, "timer_linked": false},
            "id": "p1", "leg": "B", "op": "expect",
            "msg": {"method": "PRACK"}
        });
        flow.insert(s7 + 1, prack);
    }
    let document = PivotV3::from_json(&doc.to_string()).expect("the case parses");
    Case { document, base_dir }
}

/// Every failure a run recorded against a PRACK arrival.
fn prack_failures(outcome: &Outcome) -> Vec<&Failure> {
    outcome
        .verdict
        .failures
        .iter()
        .filter(|f| match f {
            Failure::UnexpectedDatagram { arrived, .. }
            | Failure::UnmatchedDatagram { arrived, .. } => {
                matches!(arrived, Arrived::Request { method, .. } if method == "PRACK")
            }
            _ => false,
        })
        .collect()
}

/// The system's PRACK reaches leg B while B waits on the CANCEL. No step
/// scripts it, so it is the unexpected arrival it is, answered `200` out of
/// B's stack, and the CANCEL step takes the CANCEL.
#[tokio::test(start_paused = true)]
async fn the_system_s_own_prack_charges_no_step_waiting_on_a_cancel() {
    let scene = reliable_provisional_scene("pivot-system-prack-beside-cancel").await;
    let case = reliable_ring_then_cancel("system-prack-beside-cancel", false);
    let (outcome, _dir) = replay_case(&scene, case, BTreeMap::new()).await;

    let pracks = prack_failures(&outcome);
    assert!(
        matches!(pracks.as_slice(), [Failure::UnexpectedDatagram { leg, .. }] if leg == "B"),
        "the PRACK stands unexpected on B, charged to no step: {:#?}",
        outcome.verdict.failures
    );
    assert_eq!(pracks.len(), outcome.verdict.failures.len(), "{:#?}", outcome.verdict.failures);
    assert!(outcome.verdict.completed_steps.contains(&"s7".to_string()), "the CANCEL was taken");

    let b_leg = &outcome.recording.legs()["B"];
    let prack = b_leg
        .iter()
        .position(|m| m.dir == Dir::In && text(m).starts_with("PRACK "))
        .unwrap_or_else(|| panic!("no PRACK on leg B: {b_leg:#?}"));
    let cancel = b_leg
        .iter()
        .position(|m| m.dir == Dir::In && text(m).starts_with("CANCEL "))
        .unwrap_or_else(|| panic!("no CANCEL on leg B: {b_leg:#?}"));
    assert!(prack < cancel, "the PRACK reaches B while B waits on the CANCEL: {b_leg:#?}");
    let answer = &b_leg[prack + 1];
    assert!(
        answer.dir == Dir::Out
            && text(answer).starts_with("SIP/2.0 200")
            && text(answer).contains(" PRACK\r\n"),
        "{answer:#?}"
    );

    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}

/// The bound: a PRACK the document scripts behind the CANCEL is the
/// document's, so arriving first it is charged to the CANCEL step as the
/// out-of-order message it is.
#[tokio::test(start_paused = true)]
async fn a_scripted_prack_arriving_before_the_cancel_is_still_charged() {
    let scene = reliable_provisional_scene("pivot-scripted-prack-before-cancel").await;
    let case = reliable_ring_then_cancel("scripted-prack-before-cancel", true);
    let (outcome, _dir) = replay_case(&scene, case, BTreeMap::new()).await;

    let pracks = prack_failures(&outcome);
    assert!(
        matches!(
            pracks.as_slice(),
            [Failure::UnmatchedDatagram { step, leg, .. }] if step == "s7" && leg == "B"
        ),
        "the scripted PRACK is charged to the CANCEL step: {:#?}",
        outcome.verdict.failures
    );

    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}
