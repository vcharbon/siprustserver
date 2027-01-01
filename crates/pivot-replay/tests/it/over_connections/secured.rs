//! A whole lane: SIP over TLS and SRTP at both ends, through a B2BUA whose
//! relay forwards what it cannot read, on real sockets.

use std::net::IpAddr;
use std::sync::Arc;

use b2bua::anchor::{MediaRelay, NoticeAddress};
use media_anchor::RelayAnchor;
use media_relay_core::RelayConfig;
use sip_net::RealSignalingNetwork;

use super::*;
use crate::secured_media::{both, heard_under, SUITES};
use crate::shape_media::media;

/// Alice dials a number and both talk for `talk_ms`, a digit pressed 200 ms
/// in, each description as [`fixture`] has it.
fn talking_case(dir: &Path, talk_ms: u64) -> Value {
    let read = |case: &str| -> Value {
        let text = std::fs::read_to_string(fixture(case).join("scenario.json")).expect("a case");
        serde_json::from_str(&text).expect("it reads")
    };
    std::fs::create_dir_all(dir.join("resources")).expect("its resources directory");
    for sdp in ["resources/offer.sdp", "resources/answer.sdp"] {
        std::fs::copy(fixture("alice-dials-a-number").join(sdp), dir.join(sdp)).expect("copied");
    }
    let (mut document, talks) = (read("alice-dials-a-number"), read("alice-calls-bob-with-media"));
    document["media"] = talks["media"].clone();
    let (packets, until_us) = (talk_ms / 20, (talk_ms - 20) * 1000);
    for stream in document["media"]["streams"].as_array_mut().expect("its streams") {
        (stream["packets"], stream["span_us"]) = (json!(packets), json!(until_us));
        stream["payload_types"][0]["packets"] = json!(packets);
        stream["payload_types"][0]["until_us"] = json!(until_us);
        stream["talkspurts"][0]["until_us"] = json!(until_us);
        stream["telephone_events"] = json!([{ "at_us": 200_000, "packets": 8 }]);
    }
    document
}

fn written(dir: &Path, document: &Value) -> PathBuf {
    std::fs::write(dir.join("scenario.json"), document.to_string()).expect("the case written");
    dir.to_path_buf()
}

/// Both talk for 600 ms.
fn talking(dir: &Path) -> PathBuf {
    let mut document = talking_case(dir, 600);
    step_of(&mut document, "s10")["delay"]["ms"] = json!(650);
    written(dir, &document)
}

/// Both talk for 1,400 ms; 610 ms in, alice states another description in a
/// re-INVITE, and bob answers with another of his.
fn changing(dir: &Path) -> PathBuf {
    let mut document = talking_case(dir, 1_400);
    for (from, to) in [("offer", "offer-again"), ("answer", "answer-again")] {
        let at = |name: &str| dir.join("resources").join(format!("{name}.sdp"));
        let text = std::fs::read_to_string(at(from)).expect("a description");
        let again = text.replace("o=- 1 1 ", "o=- 1 2 ") + "a=ptime:20\r\n";
        std::fs::write(at(to), again).expect("the description written");
    }
    let again = [
        ("r1", "s1", "s9", 610, "offer"),
        ("r-trying", "s2", "r1", 0, ""),
        ("r2", "s3", "r1", 0, ""),
        ("r3", "s6", "r2", 10, "answer"),
        ("r4", "s7", "r3", 0, ""),
        ("r5", "s8", "r4", 0, ""),
        ("r6", "s9", "r5", 0, ""),
    ];
    let steps = again.map(|(id, like, from, ms, states)| {
        let mut step = step_of(&mut document, like).clone();
        (step["id"], step["in_dialog"]) = (json!(id), json!(true));
        (step["delay"]["from"], step["delay"]["ms"]) = (json!(format!("step:{from}")), json!(ms));
        if !states.is_empty() {
            step["msg"]["body"]["ref"] = json!(format!("resources/{states}-again.sdp"));
        }
        if step["msg"]["cseq"] == 1 {
            step["msg"]["cseq"] = json!(2);
        }
        for named in ["ruri", "to", "from"] {
            step["msg"].as_object_mut().expect("its message").remove(named);
        }
        step.as_object_mut().expect("a step").remove("confirms_dialog");
        step
    });
    let hang_up = step_of(&mut document, "s10");
    (hang_up["delay"]["from"], hang_up["delay"]["ms"]) = (json!("step:r6"), json!(850));
    let flow = document["flow"].as_array_mut().expect("its steps");
    let at = flow.iter().position(|step| step["id"] == "s10").expect("the BYE");
    flow.splice(at..at, steps);
    written(dir, &document)
}

fn step_of<'d>(document: &'d mut Value, id: &str) -> &'d mut Value {
    let steps = document["flow"].as_array_mut().expect("its steps");
    steps.iter_mut().find(|step| step["id"] == id).expect("a step")
}

/// Where the relay takes the media of both parties.
const RELAY: &str = "127.0.105.5";

/// A relay of 32 pairs on an address of its own beside the node.
fn relay(ip: IpAddr) -> MediaRelay {
    let config = RelayConfig::new(ip, 30_000, 32, Duration::from_secs(30)).expect("a relay");
    let (relay, _) = media_relay::spawn(Arc::new(RealSignalingNetwork::new()), config);
    let notices = NoticeAddress::new("nowhere");
    MediaRelay::new(Arc::new(RelayAnchor::new(relay, ip, "secured")), notices)
}

/// Under each suite the parties hear each other whole, their digits too, and
/// so they do across a change of both keys in mid-call.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn parties_on_tls_hear_each_other_under_srtp_through_a_relay_that_reads_nothing() {
    let mut lane = Lane::from_tls("over-secured", 105, false);
    lane.called_side = Some(lane.places.tls);
    lane.parties.push(over_tls(&lane.places, BOB, true));
    let rt = runtime();
    let _node = rt.block_on(async {
        let relay = relay(RELAY.parse().expect("an address"));
        lane.places.node_relaying(Sends::to_bob(Transport::Tls), relay).await
    });

    let (talking, changing) =
        (talking(&lane.dir.join("talking")), changing(&lane.dir.join("changing")));
    let cases = SUITES.map(|suite| (suite, &talking)).into_iter().chain([(SUITES[1], &changing)]);
    let cells: Vec<_> = cases
        .enumerate()
        .map(|(n, (suite, case))| {
            let (out, mut spec) = lane.cell(n, case);
            let block = spec["lane"].as_object_mut().expect("its lane");
            block.extend([
                ("sdp".to_string(), json!("rewrite")),
                ("media".to_string(), json!("shape")),
                ("srtp".to_string(), both(suite)),
            ]);
            (out, spec)
        })
        .collect();

    let (batch, exit) = lane.ran(&cells, Pace::AllAtOnce, &mut |_| {});
    assert_eq!(exit, Some(0), "{}", batch.ran.stderr);
    batch.assert_passed();
    assert_eq!((&batch.told()["opened"], &batch.told()["lost"]), (&json!(2), &json!([])));
    for (n, suite) in SUITES.into_iter().chain([SUITES[1]]).enumerate() {
        let out = &batch.ran.bundles[n];
        heard_under(out, suite);
        for leg in ["A", "B"] {
            let told = std::fs::read_to_string(out.join(format!("recording/{leg}.jsonl")));
            let told = told.expect("its recording");
            assert!(told.contains(&format!("c=IN IP4 {RELAY}")), "the relay's address: {told}");
        }
        let keys = if n == SUITES.len() { 2 } else { 1 };
        for leg in media(out)["figures"]["legs"].as_array().expect("its legs") {
            assert_eq!(leg["heard_events"], json!([{ "digit": 1, "ended": true }]), "{leg}");
            let (own, far) = (&leg["srtp"]["own_keys"], &leg["srtp"]["far_keys"]);
            assert_eq!((own, far), (&json!(keys), &json!(keys)), "{leg}");
        }
    }
}
