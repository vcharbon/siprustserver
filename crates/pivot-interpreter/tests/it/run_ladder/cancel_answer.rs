//! The 200 a CANCEL an `expect` takes is owed (RFC 3261 §9.2): a document
//! that scripts no answer to it still has a UAS behind its leg.

use super::*;

/// The cancel race with leg B's `200` to the relayed CANCEL scripted
/// `answer_ms` behind it, or not at all, and its `487` 2 s behind it: long
/// enough for the system's CANCEL to reach its Timer E rungs.
fn taken_cancel(id: &str, answer_ms: Option<u64>) -> Case {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let text = std::fs::read_to_string(base_dir.join("cancel-race.v3.json")).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["case"]["id"] = id.into();
    let flow = doc["flow"].as_array_mut().unwrap();
    let at = |flow: &[serde_json::Value], id: &str| {
        flow.iter().position(|s| s["id"] == id).expect("the step is in the race")
    };
    match answer_ms {
        Some(ms) => {
            let s8 = at(flow, "s8");
            flow[s8]["delay"]["ms"] = ms.into();
        }
        None => {
            let s8 = at(flow, "s8");
            flow.remove(s8);
        }
    }
    let s9 = at(flow, "s9");
    flow[s9]["delay"] = serde_json::json!({
        "compressible": true, "from": "step:s7", "ms": 2_000, "timer_linked": false
    });
    let document = PivotV3::from_json(&doc.to_string()).expect("the case parses");
    Case { document, base_dir }
}

fn is_cancel(m: &RecordedMessage) -> bool {
    text(m).lines().any(|line| line.starts_with("CSeq:") && line.ends_with(" CANCEL"))
}

/// Leg B's CANCEL arrival and every 200 it sent to a CANCEL.
fn cancel_and_answers(
    legs: &BTreeMap<String, Vec<RecordedMessage>>,
) -> (u64, Vec<RecordedMessage>) {
    let cancel = legs["B"]
        .iter()
        .find(|m| m.dir == Dir::In && text(m).starts_with("CANCEL "))
        .expect("the system relayed the CANCEL to leg B");
    let answers = legs["B"]
        .iter()
        .filter(|m| m.dir == Dir::Out && text(m).starts_with("SIP/2.0 200") && is_cancel(m))
        .cloned()
        .collect();
    (cancel.at_us, answers)
}

/// The document takes the CANCEL and scripts no answer: leg B answers it
/// `200` at once, as the UAS it plays must, and the system's CANCEL
/// transaction ends there instead of running its Timer E ladder until the
/// INVITE's final.
#[tokio::test(start_paused = true)]
async fn a_taken_cancel_the_document_does_not_answer_is_answered_at_once() {
    let scene = api_scene("pivot-taken-cancel-unanswered").await;
    let (outcome, _dir) =
        replay_case(&scene, taken_cancel("taken-cancel-unanswered", None), BTreeMap::new()).await;
    let legs = outcome.recording.legs();
    let (cancel_at, answers) = cancel_and_answers(&legs);
    assert_eq!(answers.len(), 1, "one 200 to the CANCEL: {:#?}", legs["B"]);
    assert!(
        answers[0].at_us - cancel_at < 50_000,
        "the 200 answers the CANCEL at once: {cancel_at} → {}",
        answers[0].at_us
    );
    assert_eq!(answers[0].step, None, "no step scripts it");
    let copies = legs["B"].iter().filter(|m| m.dir == Dir::In && m.repeat_of.is_some());
    assert_eq!(copies.filter(|m| is_cancel(m)).count(), 0, "{:#?}", legs["B"]);
    assert!(outcome.verdict.failures.is_empty(), "{:#?}", outcome.verdict.failures);
    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}

/// A document that scripts its own answer to the taken CANCEL keeps it,
/// dwell and all: the leg composes no 200 of its own.
#[tokio::test(start_paused = true)]
async fn a_taken_cancel_the_document_answers_keeps_the_scripted_answer() {
    let scene = api_scene("pivot-taken-cancel-answered").await;
    let (outcome, _dir) =
        replay_case(&scene, taken_cancel("taken-cancel-answered", Some(300)), BTreeMap::new())
            .await;
    let legs = outcome.recording.legs();
    let (cancel_at, answers) = cancel_and_answers(&legs);
    assert_eq!(answers.len(), 1, "one 200 to the CANCEL: {:#?}", legs["B"]);
    assert_eq!(answers[0].step.as_deref(), Some("s8"), "the scripted answer");
    assert!(answers[0].at_us - cancel_at >= 300_000, "its dwell is kept");
    b2bua_harness::settle_until(|| scene.b2bua.is_reaped()).await;
    scene.b2bua.assert_fully_reaped();
    scene.finish().await;
}
