//! The To-tag of the 200 a leg's UAS answers a taken CANCEL with is the one
//! the INVITE's final carries (RFC 3261 §9.2), where the flow scripts that
//! final under an early dialog of its own.

use super::*;

/// The cancel race with no answer to the CANCEL scripted: the callee rings
/// under fork `f1`, and its `487`, 2 s behind the CANCEL, rides fork `f2`.
fn final_on_another_fork() -> Case {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let text = std::fs::read_to_string(base_dir.join("cancel-race.v3.json")).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["case"]["id"] = "taken-cancel-final-on-another-fork".into();
    let flow = doc["flow"].as_array_mut().unwrap();
    let at = |flow: &[serde_json::Value], id: &str| {
        flow.iter().position(|s| s["id"] == id).expect("the step is in the race")
    };
    let s8 = at(flow, "s8");
    flow.remove(s8);
    let s4 = at(flow, "s4");
    flow[s4]["early"] = "f1".into();
    let s9 = at(flow, "s9");
    flow[s9]["early"] = "f2".into();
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
    let scene = api_scene("pivot-taken-cancel-final-on-another-fork").await;
    let (outcome, _dir) = replay_case(&scene, final_on_another_fork(), BTreeMap::new()).await;
    let legs = outcome.recording.legs();
    let sent = |prefix: &str, method: &str| {
        legs["B"]
            .iter()
            .filter(|m| m.dir == Dir::Out && text(m).starts_with(prefix))
            .find(|m| text(m).lines().any(|l| l.starts_with("CSeq:") && l.ends_with(method)))
            .unwrap_or_else(|| panic!("leg B sent {prefix} to {method}: {:#?}", legs["B"]))
            .clone()
    };
    let rang = to_tag(&sent("SIP/2.0 180", " INVITE"));
    let cancelled = to_tag(&sent("SIP/2.0 200", " CANCEL"));
    let terminated = to_tag(&sent("SIP/2.0 487", " INVITE"));
    assert_ne!(rang, terminated, "the 487 rides another fork than the 180");
    assert_eq!(cancelled, terminated, "the 200 to the CANCEL rides the 487's fork");
    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}
