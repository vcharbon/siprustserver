//! The To-tag of the 200 a leg's UAS answers a taken CANCEL with is the one
//! the INVITE's final carries (RFC 3261 §9.2), where the flow scripts that
//! final under an early dialog of its own.

use super::*;

/// The cancel race with no answer to the CANCEL scripted: the callee rings
/// under fork `f1`, then under fork `f2`, and its `487`, 2 s behind the
/// CANCEL, rides `f1`.
fn final_on_the_first_fork() -> Case {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let text = std::fs::read_to_string(base_dir.join("cancel-race.v3.json")).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["case"]["id"] = "taken-cancel-final-on-the-first-fork".into();
    let flow = doc["flow"].as_array_mut().unwrap();
    let at = |flow: &[serde_json::Value], id: &str| {
        flow.iter().position(|s| s["id"] == id).expect("the step is in the race")
    };
    let s8 = at(flow, "s8");
    flow.remove(s8);
    let s4 = at(flow, "s4");
    flow[s4]["early"] = "f1".into();
    let s5 = at(flow, "s5");
    flow[s5].as_object_mut().unwrap().remove("optional");
    let ring_again = serde_json::json!({
        "delay": {"compressible": true, "from": "step:s4", "ms": 20, "timer_linked": false},
        "early": "f2", "id": "r1", "leg": "B", "op": "send",
        "msg": {"cseq-method": "INVITE", "reason": "Ringing", "status": 180}
    });
    let relayed = serde_json::json!({
        "check": "record",
        "delay": {"compressible": true, "from": "step:r1", "ms": 0, "timer_linked": false},
        "id": "r2", "leg": "A", "op": "expect",
        "msg": {"cseq-method": "INVITE", "reason": "Ringing", "status": 180}
    });
    flow.insert(s5 + 1, relayed);
    flow.insert(s5 + 1, ring_again);
    let s6 = at(flow, "s6");
    flow[s6]["delay"] = serde_json::json!({
        "compressible": true, "from": "step:r2", "ms": 40, "timer_linked": false
    });
    let s9 = at(flow, "s9");
    flow[s9]["early"] = "f1".into();
    flow[s9]["delay"] = serde_json::json!({
        "compressible": true, "from": "step:s7", "ms": 2_000, "timer_linked": false
    });
    let document = PivotV3::from_json(&doc.to_string()).expect("the case parses");
    Case { document, base_dir }
}

/// The To-tag a recorded response carries.
fn to_tag(m: &RecordedMessage) -> String {
    let text = text(m);
    let to = text.lines().find(|line| line.starts_with("To:")).expect("a To header");
    to.split(";tag=").nth(1).expect("a To-tag").split(';').next().unwrap().trim().to_string()
}

/// The 200 to the taken CANCEL rides the fork the scripted 487 answers
/// under, not the fork that rang last.
#[tokio::test(start_paused = true)]
async fn a_taken_cancel_is_answered_under_the_tag_its_invites_final_rides() {
    let scene = api_scene("pivot-taken-cancel-final-on-the-first-fork").await;
    let (outcome, _dir) = replay_case(&scene, final_on_the_first_fork(), BTreeMap::new()).await;
    let legs = outcome.recording.legs();
    let sent = |prefix: &str, method: &str| -> Vec<String> {
        legs["B"]
            .iter()
            .filter(|m| m.dir == Dir::Out && text(m).starts_with(prefix))
            .filter(|m| text(m).lines().any(|l| l.starts_with("CSeq:") && l.ends_with(method)))
            .map(to_tag)
            .collect()
    };
    let rang = sent("SIP/2.0 180", " INVITE");
    let cancelled = sent("SIP/2.0 200", " CANCEL");
    let terminated = sent("SIP/2.0 487", " INVITE");
    assert_eq!(rang.len(), 2, "two forks rang: {:#?}", legs["B"]);
    assert_eq!(terminated, [rang[0].clone()], "the 487 rides the first fork");
    assert_eq!(cancelled, terminated, "the 200 to the CANCEL rides the 487's fork");
    assert!(outcome.verdict.failures.is_empty(), "{:#?}", outcome.verdict.failures);
    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}
