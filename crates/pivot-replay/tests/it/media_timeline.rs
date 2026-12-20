//! An authored media timeline (`PCAP2TEST_PIVOT_V3.md` §12.2) on the
//! simulated lane, under the paused clock: alice calls bob through the plain
//! system, which passes each description on as it took it, so that media
//! crosses from player to player and nothing stands between what one sends
//! and the other hears. Such a system keeps no stranger out and repairs no
//! numbering: each shape is heard as it was played, and each expectation
//! that only a system standing in the media path can meet fails here, under
//! the failure that names it. A path (§12.3) stands between a party and the
//! system, and what it loses the system never owes. Each cell is judged by
//! packets and by audio.

use std::path::{Path, PathBuf};

use pivot_replay::execute_on;
use pivot_replay::plain::PlainB2bua;
use pivot_replay::spec::RunSpec;
use serde_json::{json, Value};

use crate::plain_batch::{fixture, scratch};
use crate::shape_media::media;

/// The case at `alice-calls-bob-with-media` carrying `media`, and the
/// `paths` beside it where `media` states them, alice's offer
/// naming her socket `stated` where one is, the call lasting `call_ms`.
fn case(run: &str, media: &Value, stated: Option<&str>, call_ms: u64) -> PathBuf {
    let from = fixture("alice-calls-bob-with-media");
    let dir = scratch(&format!("timeline-case-{run}"));
    std::fs::create_dir_all(dir.join("resources")).expect("the resources directory");
    for sdp in ["resources/offer.sdp", "resources/answer.sdp"] {
        std::fs::copy(from.join(sdp), dir.join(sdp)).expect("a description");
    }
    let text = std::fs::read_to_string(from.join("scenario.json")).expect("the case");
    let mut document: Value = serde_json::from_str(&text).expect("the case reads");
    document["media"] = media.clone();
    if let Some(paths) = document["media"].as_object_mut().and_then(|m| m.remove("paths")) {
        document["paths"] = paths;
    }
    for step in document["flow"].as_array_mut().expect("its steps") {
        match step["id"].as_str() {
            Some("s1") if stated.is_some() => step["msg"]["body"]["socket"] = json!(stated),
            Some("s10") => step["delay"]["ms"] = json!(call_ms),
            _ => {}
        }
    }
    std::fs::write(dir.join("scenario.json"), document.to_string()).expect("the case written");
    dir
}

/// `case` played, judged by `judge`: the failures of its verdict, and its
/// `media.json`.
fn played(run: &str, case: &Path, judge: &str) -> (Vec<Value>, Value) {
    played_from(40_000, run, case, judge)
}

/// [`played`], the endpoints' ports counted from `rtp_base`.
fn played_from(rtp_base: u16, run: &str, case: &Path, judge: &str) -> (Vec<Value>, Value) {
    let out = scratch(&format!("timeline-{run}-{judge}"));
    let spec: RunSpec = serde_json::from_value(json!({
        "case": case,
        "out_dir": out,
        "lane": {
            "kind": "simulated",
            "ingress": "192.0.2.50:5060",
            "called_side": "192.0.2.51:5060",
            "egress_endpoint": "callee",
            "sdp": "rewrite",
            "media": "shape",
            "rtp_base": rtp_base,
            "media_judged_by": judge
        },
        "run": {
            "timing_tolerance_ms": 20,
            "endpoint_addresses": { "caller": "192.0.2.61:5060", "callee": "192.0.2.60:5070" }
        }
    }))
    .expect("a run-spec");
    execute_on(&spec, &PlainB2bua::default()).expect("the cell runs");
    let verdict = std::fs::read_to_string(out.join("verdict.json")).expect("its verdict");
    let verdict: Value = serde_json::from_str(&verdict).expect("the verdict reads");
    let failures = verdict["failures"].as_array().cloned().unwrap_or_default();
    (failures, media(&out))
}

/// Each model's failures and figures of `media` in a call of `call_ms`.
fn both(run: &str, media: &Value, stated: Option<&str>, call_ms: u64) -> Vec<(Vec<Value>, Value)> {
    ["packets", "audio"]
        .into_iter()
        .map(|judge| {
            let dir = case(&format!("{run}-{judge}"), media, stated, call_ms);
            played(run, &dir, judge)
        })
        .collect()
}

/// `ms` of audio of `leg`'s party, its first packet `after_ms` past `step`,
/// under the document's `ssrc`, played as `play` states.
fn talk(leg: &str, (step, after_ms): (&str, u64), ms: u64, ssrc: u32, play: Value) -> Value {
    let (until_us, packets) = ((ms - 20) * 1000, ms / 20);
    json!({
        "leg": leg, "sender": "peer", "ssrc": ssrc,
        "start": { "step": step, "after_us": after_ms * 1000 },
        "span_us": until_us, "packets": packets,
        "payload_types": [{ "pt": 0, "packets": packets, "from_us": 0, "until_us": until_us }],
        "interval_us_p50": 20_000, "timestamp_step": 160,
        "talkspurts": [{ "from_us": 0, "until_us": until_us }],
        "play": play
    })
}

/// The tag of each of `failures`.
fn tags(failures: &[Value]) -> Vec<&str> {
    failures.iter().filter_map(|f| f["failure"].as_str()).collect()
}

/// Per stream, its packets sent and heard.
fn counts(media: &Value) -> Vec<(u64, u64)> {
    let streams = media["figures"]["streams"].as_array().expect("its streams");
    let count = |s: &Value, of: &str| s[of].as_u64().unwrap_or_default();
    streams.iter().map(|s| (count(s, "sent"), count(s, "heard"))).collect()
}

#[test]
fn a_new_source_then_the_first_again_are_each_heard_whole_without_a_gap() {
    let media = json!({
        "streams": [
            talk("A", ("s7", 20), 600, 1, json!({})),
            talk("A", ("s7", 620), 600, 2, json!({})),
            talk("A", ("s7", 1220), 600, 1, json!({ "continues": {} })),
        ],
        "legs": [{ "leg": "B", "clean_numbering": true }]
    });
    for (failures, media) in both("sources", &media, None, 2000) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media), [(30, 30); 3], "{media:#}");
        assert_eq!(media["figures"]["legs"][1]["heard_streams"], json!(2), "two sources in all");
    }
}

/// A leap with its marker is played on by a receiver; the leg that states
/// clean numbering is told of it, in the field that leapt.
#[test]
fn a_leap_under_one_ssrc_is_played_and_breaks_a_clean_numbering() {
    for (continues, field) in [
        (json!({ "timestamp_leap_us": 60_000_000 }), "timestamp"),
        (json!({ "timestamp_leap_us": -60_000_000 }), "timestamp"),
        (json!({ "sequence_leap": 20_000 }), "sequence"),
    ] {
        let streams = [
            talk("A", ("s7", 20), 600, 1, json!({})),
            talk("A", ("s7", 620), 600, 1, json!({ "continues": continues, "marker": true })),
        ];
        let heard = json!({ "streams": streams });
        let clean =
            json!({ "streams": streams, "legs": [{ "leg": "B", "clean_numbering": true }] });
        for (failures, media) in both("leap", &heard, None, 1500) {
            assert_eq!(tags(&failures), [""; 0], "{continues}: {failures:#?}");
            assert_eq!(counts(&media)[1].0, 30, "{continues}");
        }
        for (failures, _) in both("leap-clean", &clean, None, 1500) {
            assert_eq!(tags(&failures), ["media-leapt"], "{continues}: {failures:#?}");
            assert_eq!(failures[0]["field"], json!(field));
        }
    }
}

/// Alice's offer names her further socket: she talks from it and hears on
/// it. What bob sends is not heard on the socket she never stated.
#[test]
fn a_description_names_a_further_socket_which_hears_and_sends() {
    let cell = |on: &str| {
        json!({
            "streams": [
                talk("A", ("s7", 20), 600, 1, json!({ "socket": "new" })),
                talk("B", ("s9", 20), 600, 2, json!({ "expect": { "heard": "all", "on": on } })),
            ],
            "legs": [{ "leg": "A", "sockets": [{ "name": "new" }, { "name": "spare" }] }]
        })
    };
    for (failures, media) in both("socket", &cell("new"), Some("new"), 900) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media), [(30, 30); 2]);
    }
    for (failures, media) in both("socket-spare", &cell("spare"), Some("new"), 900) {
        assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
        assert_eq!(counts(&media), [(30, 30), (30, 0)]);
    }
}

/// A stream no one may hear, beside alice's own and apart in voice: heard
/// through a system that stands in no media path, it fails; where the case
/// only shows it, it does not.
#[test]
fn a_stranger_s_stream_heard_fails_where_no_one_may_hear_it() {
    let cell = |heard: &str| {
        let play = json!({ "socket": "stray", "expect": { "heard": heard } });
        json!({
            "streams": [
                talk("A", ("s7", 20), 1000, 1, json!({ "expect": { "heard": "any" } })),
                talk("A", ("s7", 20), 1000, 9, play),
            ],
            "legs": [{ "leg": "A", "sockets": [{ "name": "stray", "stranger": true }] }]
        })
    };
    for (failures, media) in both("stranger", &cell("any"), None, 1200) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media)[0].0, 50, "alice goes on beside it");
    }
    let dir = case("stranger-nothing", &cell("nothing"), None, 1200);
    let (failures, _) = played("stranger-nothing", &dir, "packets");
    assert_eq!(tags(&failures), ["media-heard"], "{failures:#?}");
    assert_eq!(failures[0]["heard_ms"], json!(1000));
}

#[test]
fn a_stream_starts_from_a_step_of_the_other_leg() {
    let media = json!({ "streams": [talk("B", ("s7", 100), 400, 2, json!({}))] });
    for (failures, media) in both("other-leg", &media, None, 800) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media), [(20, 20)]);
    }
}

#[test]
fn a_stated_digit_is_sent_and_heard_as_stated() {
    let mut pressed = talk("A", ("s7", 20), 1000, 1, json!({}));
    pressed["telephone_events"] = json!([{ "at_us": 200_000, "packets": 8, "digit": 5 }, { "at_us": 600_000, "packets": 8, "digit": 11 }]);
    for (failures, media) in both("digits", &json!({ "streams": [pressed] }), None, 1300) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        let heard = media["figures"]["legs"][1]["heard_events"].as_array().cloned();
        let digits: Vec<Value> =
            heard.unwrap_or_default().iter().map(|e| e["digit"].clone()).collect();
        assert_eq!(digits, [json!(5), json!(11)]);
    }
}

/// A second of alice's audio and one of bob's, alice behind `hops`.
fn behind(hops: &Value) -> Value {
    json!({
        "streams": [
            talk("A", ("s7", 20), 1000, 1, json!({})),
            talk("B", ("s9", 20), 1000, 2, json!({})),
        ],
        "paths": [{ "legs": ["A"], "hops": hops }]
    })
}

/// A path's draws are the case's own: what it loses does not depend on the
/// ports a run binds.
#[test]
fn a_path_loses_the_same_packets_whatever_ports_the_run_binds() {
    let hops = json!([{ "kind": "loss", "percent": 20 }, { "kind": "duplicate", "percent": 20 }]);
    let dir = case("ports", &behind(&hops), None, 1300);
    let spans = |rtp_base: u16| {
        let (failures, media) =
            played_from(rtp_base, &format!("ports-{rtp_base}"), &dir, "packets");
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        (counts(&media)[0], media["figures"]["legs"][0]["sent"].as_u64())
    };
    let first = spans(40_000);
    assert!(first.0 .0 < 50, "nothing was lost: {first:?}");
    for rtp_base in [41_000, 42_000, 43_000] {
        assert_eq!(spans(rtp_base), first, "from port {rtp_base}");
    }
}

/// What the path loses, holds back, shuffles or repeats is the path's: every
/// packet that left it is owed and heard, in either model.
#[test]
fn a_path_s_own_losses_are_not_the_system_s() {
    let outage = json!({
        "kind": "outage", "start": { "step": "s7", "after_us": 300_000 }, "lasts_us": 400_000
    });
    for (hop, sent) in [
        (json!({ "kind": "loss", "percent": 30, "burst": 3 }), 25..45),
        (outage, 30..31),
        (json!({ "kind": "delay", "by_us": 30_000, "jitter_us": 50_000 }), 50..51),
        (json!({ "kind": "duplicate", "percent": 50 }), 50..51),
    ] {
        for (failures, media) in both("path", &behind(&json!([hop])), None, 1300) {
            assert_eq!(tags(&failures), [""; 0], "{hop}: {failures:#?}");
            let counts = counts(&media);
            assert!(sent.contains(&counts[0].0), "{hop}: {counts:?}");
            assert_eq!(counts[1], (50, 50), "what the system sends crosses no hop");
        }
    }
}

/// Behind a translator alice states an address of her own network. A system
/// that sends to what a description states, and never to where the media
/// came from, reaches no one there; she is still heard.
#[test]
fn a_party_behind_a_translator_is_not_reached_at_the_address_it_states() {
    let nat = json!([{ "kind": "nat", "private": { "A": "10.0.0.10" }, "filtered": true }]);
    for (failures, media) in both("nat", &behind(&nat), None, 1300) {
        assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
        assert_eq!(failures[0]["from_leg"], json!("B"));
        assert_eq!(counts(&media), [(50, 50), (50, 0)]);
    }
}

/// Two phones behind one router state two private addresses and leave from
/// one public one; a rebind moves what each sends to a new port of it, and
/// both are heard across it.
#[test]
fn two_parties_behind_one_translator_leave_from_one_address_and_move_with_it() {
    let nat = json!([{
        "kind": "nat", "private": { "A": "10.0.0.10", "B": "10.0.0.11" },
        "rebinds": [{ "step": "s7", "after_us": 500_000 }]
    }]);
    let mut cell = behind(&nat);
    cell["paths"][0]["legs"] = json!(["A", "B"]);
    for stream in cell["streams"].as_array_mut().expect("streams") {
        stream["play"] = json!({ "expect": { "heard": "any" } });
    }
    for (failures, media) in both("two-behind", &cell, None, 1300) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media)[0].0, 50, "one stream before and after the rebind");
        let legs = media["figures"]["legs"].as_array().expect("its legs").clone();
        let ips: Vec<String> = legs
            .iter()
            .map(|leg| leg["local"].as_str().expect("its address"))
            .map(|local| local.rsplit_once(':').expect("a port").0.to_string())
            .collect();
        assert_eq!(ips, ["192.0.2.61", "192.0.2.61"]);
    }
}
