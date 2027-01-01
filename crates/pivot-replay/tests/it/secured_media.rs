//! A lane whose media is SRTP on an end or on both (RFC 4568): the parties'
//! descriptions carry their keys through the plain system, which passes them
//! on as it took them, on the simulated fabric and through the relay of a
//! B2BUA on real sockets.

use std::path::{Path, PathBuf};

use pivot_replay::execute_on;
use pivot_replay::exit_code;
use pivot_replay::plain::PlainB2bua;

use crate::plain_batch::{answers, fixture, scratch};
use crate::shape_media::{anchored_batch, media, with_events, Cell};
use crate::simulated_media::{spec, verdict_text};

const SUITES: [&str; 3] = ["AEAD_AES_256_GCM", "AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"];

/// A lane in shape mode whose SRTP is `srtp`.
fn lane(srtp: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "sdp": "rewrite", "media": "shape", "srtp": srtp })
}

/// Both ends of a lane under `suite` alone.
fn both(suite: &str) -> serde_json::Value {
    let end = serde_json::json!({ "suites": [suite] });
    serde_json::json!({ "caller": end, "called": end })
}

/// Every message the bundle at `out` recorded, as text.
fn recorded(out: &Path) -> String {
    let files = std::fs::read_dir(out.join("recording")).expect("its recording");
    files.map(|file| std::fs::read_to_string(file.unwrap().path()).expect("a leg")).collect()
}

/// That each leg of the bundle at `out` was heard whole under `suite`.
fn heard_under(out: &Path, suite: &str) {
    let media = media(out);
    for s in media["figures"]["streams"].as_array().expect("its streams") {
        assert_eq!((&s["cut"], &s["lost"]), (&"normal".into(), &"normal".into()), "{s}");
    }
    let legs = media["figures"]["legs"].as_array().expect("its legs");
    assert_eq!(legs.len(), 2);
    for leg in legs {
        let srtp = &leg["srtp"];
        assert_eq!(srtp["suite"], suite, "{leg}");
        assert!(srtp.get("refused").is_none() && srtp.get("faults").is_none(), "{leg}");
        assert_eq!(srtp["protected"], leg["sent"], "{leg}");
        assert_eq!(srtp["unprotected"], leg["heard"], "{leg}");
    }
}

#[test]
fn both_ends_hear_each_other_under_each_suite() {
    for suite in SUITES {
        let spec = spec(&format!("secured-{suite}"), lane(both(suite)));
        let result = execute_on(&spec, &PlainB2bua::default());
        assert_eq!(exit_code(&result), 0, "{}", verdict_text(&spec.out_dir));
        heard_under(&spec.out_dir, suite);
        let said = recorded(&spec.out_dir);
        assert!(said.contains("RTP/SAVP") && !said.contains("RTP/AVP"), "its profile: {said}");
        let line = format!("a=crypto:1 {suite} inline:");
        assert!(said.contains(&line), "a key as it was sent: {said}");
    }
}

#[test]
fn a_called_party_of_rtp_offered_srtp_refuses_it_and_the_cell_says_why() {
    let srtp = serde_json::json!({ "caller": {} });
    let spec = spec("secured-caller", lane(srtp));
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(exit_code(&result), 1, "{}", verdict_text(&spec.out_dir));
    assert!(answers(&spec.out_dir).contains(&("media".into(), "fail".into())));
    let verdict: serde_json::Value =
        serde_json::from_str(&verdict_text(&spec.out_dir)).expect("its verdict");
    let refused = verdict["failures"].as_array().expect("its failures").iter();
    let refused: Vec<_> = refused.filter(|f| f["failure"] == "media-key-refused").collect();
    let [refused] = refused[..] else { panic!("one: {verdict}") };
    assert_eq!((&refused["leg"], &refused["fault"]), (&"B".into(), &"secured-profile".into()));
}

/// The media cell, its parties' descriptions those of a call of SRTP: its
/// copy under `run`'s scratch directory.
fn captured_secured(run: &str) -> PathBuf {
    let case = scratch(&format!("{run}-case"));
    std::fs::create_dir_all(case.join("resources")).expect("its resources directory");
    let from = fixture("alice-calls-bob-with-media");
    std::fs::copy(from.join("scenario.json"), case.join("scenario.json")).expect("the case");
    for resource in ["resources/offer.sdp", "resources/answer.sdp"] {
        let text = std::fs::read_to_string(from.join(resource)).expect("a description");
        let key = "a=crypto:5 AES_CM_128_HMAC_SHA1_80 \
                   inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj\r\n";
        let text = text.replace("RTP/AVP", "RTP/SAVP") + key;
        std::fs::write(case.join(resource), text).expect("a description");
    }
    case
}

#[test]
fn a_party_without_srtp_states_none_whatever_its_capture_held() {
    let mut spec = spec("unsecured", serde_json::json!({ "sdp": "rewrite", "media": "shape" }));
    spec.case = captured_secured("unsecured");
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(exit_code(&result), 0, "{}", verdict_text(&spec.out_dir));
    let said = recorded(&spec.out_dir);
    assert!(said.contains("RTP/AVP") && !said.contains("RTP/SAVP"), "{said}");
    assert!(!said.contains("a=crypto"), "{said}");
    for leg in media(&spec.out_dir)["figures"]["legs"].as_array().expect("its legs") {
        assert!(leg.get("srtp").is_none(), "{leg}");
    }
}

/// The key a captured description held is never sent: the party's own is.
#[test]
fn a_captured_key_is_left_out_of_a_secured_party_s_description() {
    let mut spec = spec("recaptured", lane(both(SUITES[2])));
    spec.case = captured_secured("recaptured");
    let result = execute_on(&spec, &PlainB2bua::default());
    assert_eq!(exit_code(&result), 0, "{}", verdict_text(&spec.out_dir));
    heard_under(&spec.out_dir, SUITES[2]);
    assert!(!recorded(&spec.out_dir).contains("d0RmdmcmVCsp"), "the captured key was sent");
}

/// The relay forwards what it cannot read: audio and telephone events cross
/// it whole under each suite.
#[test]
fn both_ends_hear_each_other_through_a_relay_that_reads_nothing() {
    let case = with_events("secured");
    let cells: Vec<Cell> = SUITES.map(|suite| (case.clone(), lane(both(suite)))).into();
    let (cells, bundles, released) = anchored_batch("secured", false, &cells);
    assert_eq!(released.len(), SUITES.len(), "{released:?}");
    for ((cell, out), suite) in cells.iter().zip(&bundles).zip(SUITES) {
        assert_eq!(cell["exit"], 0, "{cell} {}", verdict_text(out));
        heard_under(out, suite);
        for leg in media(out)["figures"]["legs"].as_array().expect("its legs") {
            let heard = serde_json::json!([{"digit": 1, "ended": true}]);
            assert_eq!(leg["heard_events"], heard, "{leg}");
        }
    }
}
