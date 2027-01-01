//! Cells that play their signalling alone: each party's descriptions state the
//! media its end of the lane has (RFC 4568), whatever the capture held.

use std::path::PathBuf;

use pivot_replay::execute_on;
use pivot_replay::exit_code;
use pivot_replay::plain::PlainB2bua;
use serde_json::{json, Value};

use crate::secured_media::{both, captured_secured, recorded, SUITES};
use crate::simulated_media::{spec, verdict_text};

/// The start of the key the capture's descriptions state.
const CAPTURED: &str = "d0RmdmcmVCsp";

/// The captured call of SRTP replayed without media on a lane of the SDP plane
/// `sdp` and the ends `srtp`: its exit and its bundle.
fn played(run: &str, sdp: &str, srtp: Option<Value>) -> (i32, PathBuf) {
    let mut lane = json!({ "sdp": sdp });
    if let Some(srtp) = srtp {
        lane["srtp"] = srtp;
    }
    let mut spec = spec(run, lane);
    spec.case = captured_secured(run);
    (exit_code(&execute_on(&spec, &PlainB2bua::default())), spec.out_dir)
}

#[test]
fn an_end_of_rtp_states_rtp_and_no_key() {
    let (exit, out) = played("alone-rtp", "rewrite", None);
    assert_eq!(exit, 0, "{}", verdict_text(&out));
    let said = recorded(&out);
    assert!(said.contains("RTP/AVP") && !said.contains("RTP/SAVP"), "{said}");
    assert!(!said.contains("a=crypto"), "{said}");
}

#[test]
fn an_end_of_srtp_states_a_key_of_its_own() {
    let (exit, out) = played("alone-srtp", "rewrite", Some(both(SUITES[1])));
    assert_eq!(exit, 0, "{}", verdict_text(&out));
    let said = recorded(&out);
    assert!(said.contains("RTP/SAVP") && !said.contains("RTP/AVP"), "{said}");
    assert!(said.contains(&format!("a=crypto:1 {} inline:", SUITES[1])), "{said}");
    assert!(!said.contains(CAPTURED), "{said}");
}

/// The called party of RTP refuses the stream offered under SRTP (RFC 3264
/// §6), which its case does not.
#[test]
fn an_end_of_rtp_offered_srtp_fails_the_cell() {
    let (exit, out) = played("alone-half", "rewrite", Some(json!({ "caller": {} })));
    assert_eq!(exit, 1, "{}", verdict_text(&out));
    let verdict: Value = serde_json::from_str(&verdict_text(&out)).expect("its verdict");
    let failures = verdict["failures"].as_array().expect("its failures").iter();
    let refused = failures.filter(|failure| failure["failure"] == "media-key-refused");
    let refused: Vec<_> = refused.map(|f| (f["leg"].as_str(), f["fault"].as_str())).collect();
    assert_eq!(refused, [(Some("B"), Some("secured-profile"))], "{verdict}");
}

/// Under the `verbatim` plane every description rides as stored.
#[test]
fn a_description_sent_verbatim_is_the_capture_s() {
    let (_, out) = played("alone-verbatim", "verbatim", Some(both(SUITES[1])));
    assert!(recorded(&out).contains(CAPTURED));
}
