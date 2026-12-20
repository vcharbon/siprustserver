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

/// `case`, its resource `sdp` ending with the line `line`, the one naming
/// `without` left out where one is.
fn restating(case: &Path, sdp: &str, line: &str, without: Option<&str>) {
    let at = case.join("resources").join(sdp);
    let text = std::fs::read_to_string(&at).expect("a description");
    let kept = text.lines().filter(|line| without.is_none_or(|w| !line.contains(w)));
    let stated: Vec<&str> = kept.chain([line]).filter(|line| !line.is_empty()).collect();
    std::fs::write(&at, stated.join("\r\n") + "\r\n").expect("the description written");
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

/// What a description the system sent kept from being said was owed all the
/// same; what the party's own description closed is owed to no one.
#[test]
fn a_talk_the_system_s_description_keeps_silent_is_lost() {
    let media = json!({ "streams": [
        talk("A", ("s7", 20), 1000, 1, json!({})),
        talk("B", ("s9", 20), 1000, 2, json!({})),
    ] });
    for judge in ["packets", "audio"] {
        let dir = case(&format!("shut-{judge}"), &media, None, 1300);
        restating(&dir, "answer.sdp", "a=inactive", None);
        let (failures, media) = played("shut", &dir, judge);
        assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
        assert_eq!(failures[0]["from_leg"], json!("A"));
        assert_eq!(failures[0]["lost_ms"], json!(1000));
        assert_eq!(counts(&media), [(0, 0); 2]);
    }
}

#[test]
fn a_talk_whose_payload_type_the_system_s_answer_leaves_out_is_lost() {
    let media = json!({ "streams": [talk("A", ("s7", 20), 1000, 1, json!({}))] });
    let dir = case("left-out", &media, None, 1300);
    leaving_out_the_payload_type(&dir);
    let (failures, _) = played("left-out", &dir, "packets");
    assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
    assert_eq!(failures[0]["lost_ms"], json!(1000));
}

/// The first packets of a talk that goes on in a numbering are its own,
/// lost on its path or overtaken there: none is the talk's before.
#[test]
fn a_talk_that_goes_on_owns_its_packets_whatever_its_path_did_to_the_first() {
    let cell = |on: &Value, hops: Value| {
        json!({
            "streams": [
                talk("B", ("s9", 20), 600, 2, json!({})),
                talk("B", ("s9", 620), 600, 2, json!({ "continues": {}, "expect": on })),
            ],
            "legs": [{ "leg": "A", "sockets": [{ "name": "spare" }] }],
            "paths": [{ "legs": ["B"], "hops": hops }]
        })
    };
    let outage = json!([{
        "kind": "outage", "start": { "step": "s9", "after_us": 600_000 }, "lasts_us": 60_000
    }]);
    let elsewhere = cell(&json!({ "heard": "all", "on": "spare" }), outage);
    for (failures, media) in both("goes-on-lost", &elsewhere, None, 1500) {
        assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
        assert_eq!(failures[0]["stream"], json!(1));
        assert!(counts(&media)[1].0 >= 27, "{media:#}");
    }
    let jitter = json!([{ "kind": "delay", "by_us": 40_000, "jitter_us": 40_000 }]);
    for (failures, media) in
        both("goes-on-late", &cell(&json!({ "heard": "all" }), jitter), None, 1500)
    {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media), [(30, 30); 2]);
    }
}

/// One numbering from the leg's own socket, to a further one and back: each
/// talk goes on where the one before ended, wherever it left from.
#[test]
fn a_numbering_goes_on_across_the_sockets_it_leaves_from() {
    let on = |socket: Option<&str>| match socket {
        Some(socket) => json!({ "continues": {}, "socket": socket }),
        None => json!({ "continues": {} }),
    };
    let mut streams = vec![talk("A", ("s7", 20), 800, 1, json!({}))];
    for (nth, socket) in [Some("new"), None, Some("new")].into_iter().enumerate() {
        let after_ms = 820 + 800 * u64::try_from(nth).expect("a count");
        streams.push(talk("A", ("s7", after_ms), 800, 1, on(socket)));
    }
    let media = json!({
        "streams": streams,
        "legs": [
            { "leg": "A", "sockets": [{ "name": "new" }] },
            { "leg": "B", "clean_numbering": true }
        ]
    });
    for (failures, media) in both("across", &media, None, 3600) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(counts(&media), [(40, 40); 4]);
    }
}

/// A clean numbering is told of a sequence number worth more than 500 ms of
/// packets off its time, and of a leap made as the sender moved.
#[test]
fn a_clean_numbering_is_broken_by_a_short_leap_and_by_one_at_a_move() {
    let cell = |play: &Value| {
        json!({
            "streams": [talk("A", ("s7", 20), 600, 1, json!({})), talk("A", ("s7", 620), 600, 1, play.clone())],
            "legs": [
                { "leg": "A", "sockets": [{ "name": "new" }] },
                { "leg": "B", "clean_numbering": true }
            ]
        })
    };
    let moved = json!({ "socket": "new", "continues": { "timestamp_leap_us": 60_000_000 } });
    for (nth, (play, leapt)) in [
        (json!({ "continues": { "sequence_leap": 2000 } }), vec!["sequence"]),
        (json!({ "continues": { "sequence_leap": -50 } }), vec!["sequence"]),
        (json!({ "continues": { "sequence_leap": 20 } }), vec![]),
        (moved, vec!["timestamp"]),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = case(&format!("short-{nth}"), &cell(&play), None, 1500);
        let (failures, _) = played(&format!("short-{nth}"), &dir, "packets");
        let fields: Vec<&str> = failures.iter().filter_map(|f| f["field"].as_str()).collect();
        assert_eq!(fields, leapt, "{play}: {failures:#?}");
        assert_eq!(failures.len(), leapt.len(), "{play}: {failures:#?}");
    }
}

/// `talk` pressing each `(at_ms, digit)`.
fn pressing(mut talk: Value, digits: &[(u64, u8)]) -> Value {
    let event =
        |(at_ms, digit): &(u64, u8)| json!({ "at_us": at_ms * 1000, "packets": 8, "digit": digit });
    talk["telephone_events"] = digits.iter().map(event).collect();
    talk
}

/// A digit its party's own path lost whole was never owed, and the next is
/// held to the one heard.
#[test]
fn a_digit_lost_on_the_path_is_not_the_system_s() {
    let pressed = pressing(talk("A", ("s7", 20), 1000, 1, json!({})), &[(200, 1), (600, 5)]);
    let outage = json!([{
        "kind": "outage", "start": { "step": "s7", "after_us": 150_000 }, "lasts_us": 300_000
    }]);
    let media = json!({ "streams": [pressed], "paths": [{ "legs": ["A"], "hops": outage }] });
    for (failures, media) in both("digit-path", &media, None, 1300) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
        assert_eq!(media["figures"]["streams"][0]["events"][0]["digit"], json!(5));
    }
}

/// Digits pressed across two sockets are heard in the order pressed, and one
/// the case says arrives elsewhere than it does is lost.
#[test]
fn digits_are_held_to_the_order_pressed_and_to_the_socket_stated() {
    let pressed = |on: Option<&str>| {
        let expect = on.map_or(json!({}), |on| json!({ "expect": { "heard": "all", "on": on } }));
        json!({
            "streams": [pressing(talk("B", ("s9", 20), 600, 2, expect), &[(200, 7)])],
            "legs": [{ "leg": "A", "sockets": [{ "name": "spare" }] }]
        })
    };
    let failed = |run: &str, media: &Value| {
        let dir = case(run, media, None, 900);
        played(run, &dir, "packets").0
    };
    assert_eq!(tags(&failed("digit-here", &pressed(None))), [""; 0]);
    assert_eq!(
        tags(&failed("digit-elsewhere", &pressed(Some("spare")))),
        ["media-lost", "media-event-lost"]
    );
}

/// The answer of `case` without the payload type its parties say.
fn leaving_out_the_payload_type(case: &Path) {
    let answer = case.join("resources/answer.sdp");
    let text = std::fs::read_to_string(&answer).expect("the answer");
    let left = |line: &str| match line.split_once(" RTP/AVP ") {
        Some((port, _)) => format!("{port} RTP/AVP 8"),
        None => line.to_string(),
    };
    let left: Vec<String> = text.lines().map(left).collect();
    std::fs::write(&answer, left.join("\r\n") + "\r\n").expect("the answer written");
}

/// Talks each too short to fail alone are heard by one listener: gone one
/// after another, they are as long a silence as one talk.
#[test]
fn short_talks_one_after_another_gone_whole_are_a_long_silence() {
    let five = |expect: &Value| {
        let talks = (0..5u32).map(|nth| {
            let after_ms = 20 + 400 * u64::from(nth);
            talk("A", ("s7", after_ms), 400, nth + 1, json!({ "expect": expect }))
        });
        json!({
            "streams": talks.collect::<Vec<_>>(),
            "legs": [{ "leg": "B", "sockets": [{ "name": "spare" }] }]
        })
    };
    let silenced = |run: &str, media: &Value, shut: &dyn Fn(&Path)| {
        for judge in ["packets", "audio"] {
            let dir = case(&format!("{run}-{judge}"), media, None, 2300);
            shut(&dir);
            let (failures, _) = played(run, &dir, judge);
            assert_eq!(tags(&failures), ["media-silent"], "{run}: {failures:#?}");
            assert_eq!(failures[0]["from_leg"], json!("A"), "{run}");
            assert_eq!(failures[0]["missed_ms"], json!(2000), "{run}");
        }
    };
    let all = five(&json!({ "heard": "all" }));
    silenced("short-shut", &all, &|dir| restating(dir, "answer.sdp", "a=inactive", None));
    silenced("short-left-out", &all, &leaving_out_the_payload_type);
    silenced("short-unheard", &five(&json!({ "heard": "all", "on": "spare" })), &|_| ());
}

/// What a talk was to say is what it is held to: not the rest of one cut
/// short by the next, nor its own pauses.
#[test]
fn talks_cut_short_or_paused_gone_whole_are_a_long_silence() {
    let unheard = json!({ "expect": { "heard": "all", "on": "spare" } });
    let cut = (0..5u32).map(|nth| {
        let lasts_ms = if nth == 4 { 400 } else { 1000 };
        talk("A", ("s7", 20 + 400 * u64::from(nth)), lasts_ms, nth + 1, unheard.clone())
    });
    let paused = (0..5u32).map(|nth| {
        let mut talk =
            talk("A", ("s7", 20 + 1000 * u64::from(nth)), 1000, nth + 1, unheard.clone());
        talk["packets"] = json!(24);
        talk["talkspurts"] = json!([
            { "from_us": 0, "until_us": 220_000 },
            { "from_us": 760_000, "until_us": 980_000 }
        ]);
        talk
    });
    let shapes: [(&str, Vec<Value>, u64, u64); 2] =
        [("cut", cut.collect(), 2300, 2000), ("paused", paused.collect(), 5300, 2400)];
    for (run, streams, call_ms, missed_ms) in shapes {
        let legs = json!([{ "leg": "B", "sockets": [{ "name": "spare" }] }]);
        let media = json!({ "streams": streams, "legs": legs });
        for (failures, _) in both(run, &media, None, call_ms) {
            assert_eq!(tags(&failures), ["media-silent"], "{run}: {failures:#?}");
            assert_eq!(failures[0]["missed_ms"], json!(missed_ms), "{run}");
        }
    }
}

/// What a party says beside its talks is a line of its own: heard, it hides
/// nothing of theirs.
#[test]
fn a_line_of_talk_gone_whole_is_silent_though_another_beside_it_is_heard() {
    let five = |play: Value, from: u32| {
        (0..5u32).map(move |nth| {
            let after_ms = 20 + 400 * u64::from(nth);
            talk("A", ("s7", after_ms), 400, from + nth, play.clone())
        })
    };
    let own = five(json!({ "expect": { "heard": "all", "on": "spare" } }), 1);
    let beside = five(json!({ "socket": "new", "beside": true }), 11);
    let media = json!({
        "streams": own.chain(beside).collect::<Vec<_>>(),
        "legs": [
            { "leg": "B", "sockets": [{ "name": "spare" }] },
            { "leg": "A", "sockets": [{ "name": "new" }] }
        ]
    });
    let dir = case("beside-heard", &media, None, 2300);
    let (failures, _) = played("beside-heard", &dir, "packets");
    assert_eq!(tags(&failures), ["media-silent"], "{failures:#?}");
    assert_eq!(failures[0]["streams"], json!([0, 1, 2, 3, 4]));
}

/// Talks follow one another as they fell due, not as the case lists them;
/// one of which nothing was owed, or that the rig cannot play, parts none.
#[test]
fn talks_gone_whole_follow_one_another_as_they_fell_due() {
    let unheard = json!({ "expect": { "heard": "all", "on": "spare" } });
    let lost = |after_ms, ssrc| talk("A", ("s7", after_ms), 400, ssrc, unheard.clone());
    let heard = talk("A", ("s7", 420), 400, 9, json!({}));
    let gone = |ssrc| {
        let mut gone = lost(20, ssrc);
        gone["payload_types"][0]["pt"] = json!(9);
        gone
    };
    let outage = json!([{ "legs": ["A"], "hops": [{
        "kind": "outage", "start": { "step": "s7", "after_us": 410_000 }, "lasts_us": 400_000
    }] }]);
    let silent = Some(800);
    let shapes = [
        ("heard-between", vec![lost(820, 1), lost(20, 2), heard.clone()], json!([]), None),
        ("owed-nothing", vec![lost(20, 1), heard, lost(820, 2)], outage, silent),
        ("never-due", vec![gone(1), gone(2)], json!([]), Some(760)),
    ];
    for (run, streams, paths, missed_ms) in shapes {
        let legs = json!([{ "leg": "B", "sockets": [{ "name": "spare" }] }]);
        let mut media = json!({ "streams": streams, "legs": legs });
        if paths != json!([]) {
            media["paths"] = paths;
        }
        let dir = case(run, &media, None, 1500);
        let (failures, _) = played(run, &dir, "packets");
        let missed: Vec<u64> = failures.iter().filter_map(|f| f["missed_ms"].as_u64()).collect();
        assert_eq!(missed, Vec::from_iter(missed_ms), "{run}: {failures:#?}");
        assert_eq!(failures.len(), missed.len(), "{run}: {failures:#?}");
    }
}

/// Two talks said at once and both missed are one silence, as long as one.
#[test]
fn talks_said_at_once_and_both_missed_are_one_silence() {
    let unheard = json!({ "heard": "all", "on": "spare" });
    let beside = json!({ "expect": unheard, "socket": "new", "beside": true });
    let media = json!({
        "streams": [
            talk("A", ("s7", 20), 400, 1, json!({ "expect": unheard })),
            talk("A", ("s7", 20), 400, 2, beside),
            talk("A", ("s7", 1020), 1000, 3, json!({})),
        ],
        "legs": [
            { "leg": "B", "sockets": [{ "name": "spare" }] },
            { "leg": "A", "sockets": [{ "name": "new" }] }
        ]
    });
    for (failures, _) in both("at-once", &media, None, 2300) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
    }
}

/// The INVITE offers nothing, so the 200 does and the ACK answers it
/// (RFC 3264 §4, RFC 3261 §13.2.1): the answer closes the direction as any
/// other does.
#[test]
fn a_talk_the_answer_in_an_ack_keeps_silent_is_lost() {
    let media = json!({ "streams": [talk("B", ("s9", 20), 1000, 2, json!({}))] });
    for (line, failed) in [("a=inactive", vec!["media-lost"]), ("a=sendrecv", vec![])] {
        let dir = case("ack-answers", &media, None, 1300);
        restating(&dir, "offer.sdp", line, None);
        offering_late(&dir);
        for judge in ["packets", "audio"] {
            let (failures, _) = played("ack-answers", &dir, judge);
            assert_eq!(tags(&failures), failed, "{line}: {failures:#?}");
        }
    }
}

/// `case`'s offer moved from its INVITE to its ACK, as the answer to its
/// 200's description.
fn offering_late(case: &Path) {
    let at = case.join("scenario.json");
    let text = std::fs::read_to_string(&at).expect("the case");
    let mut document: Value = serde_json::from_str(&text).expect("the case reads");
    for step in document["flow"].as_array_mut().expect("its steps") {
        match step["id"].as_str() {
            Some("s1" | "s3") => {
                step["msg"].as_object_mut().and_then(|msg| msg.remove("body"));
            }
            Some("s8") => {
                let offer = "resources/offer.sdp";
                step["msg"]["body"] = json!({ "ref": offer, "rewrite": ["c=addr", "m=port"] });
            }
            Some("s9") => step["msg"]["body"] = json!({ "mode": "sdp-present" }),
            _ => {}
        }
    }
    std::fs::write(&at, document.to_string()).expect("the case written");
}

/// A leg's own socket has a name too, so that a case says what must not
/// have moved.
#[test]
fn a_stream_is_held_to_the_listener_s_own_socket() {
    let cell = |stated: Option<&str>| {
        let media = json!({
            "streams": [talk("B", ("s9", 20), 600, 2, json!({ "expect": { "heard": "all", "on": "own" } }))],
            "legs": [{ "leg": "A", "sockets": [{ "name": "new" }] }]
        });
        both("own-socket", &media, stated, 900)
    };
    for (failures, _) in cell(None) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
    }
    for (failures, _) in cell(Some("new")) {
        assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
    }
}

/// A digit ended by the next talk's start: its finals go before that talk's
/// first packet, whose own digits keep their places.
#[test]
fn a_digit_running_into_the_next_talk_leaves_that_talk_s_digits_their_places() {
    for play in [json!({}), json!({ "continues": {} })] {
        let ssrc = if play == json!({}) { 2 } else { 1 };
        let media = json!({ "streams": [
            pressing(talk("A", ("s7", 20), 1000, 1, json!({})), &[(900, 1)]),
            pressing(talk("A", ("s7", 1020), 1000, ssrc, play.clone()), &[(400, 5)]),
        ] });
        for (failures, media) in both("digit-into", &media, None, 2300) {
            assert_eq!(tags(&failures), [""; 0], "{play}: {failures:#?}");
            assert_eq!(media["figures"]["streams"][1]["events"][0]["digit"], json!(5), "{play}");
        }
    }
}

/// A digit stated on a talk that never played was never sent.
#[test]
fn a_digit_of_a_talk_never_played_is_lost() {
    let one = pressing(talk("A", ("s7", 20), 400, 1, json!({})), &[(100, 5)]);
    let dir = case("digit-unplayed", &json!({ "streams": [one] }), None, 900);
    leaving_out_the_payload_type(&dir);
    let (failures, _) = played("digit-unplayed", &dir, "packets");
    assert_eq!(tags(&failures), ["media-event-lost"], "{failures:#?}");
}

/// What a case describes of the system's own streams is no one's to press.
#[test]
fn a_digit_of_a_stream_the_system_sends_is_not_owed() {
    let mut system = pressing(talk("A", ("s7", 20), 1000, 5, json!({})), &[(200, 7)]);
    system["sender"] = json!("sut");
    system.as_object_mut().and_then(|stream| stream.remove("play"));
    let bob = pressing(talk("B", ("s9", 20), 1000, 2, json!({})), &[(200, 7)]);
    for (failures, _) in both("digit-system", &json!({ "streams": [bob, system] }), None, 1300) {
        assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
    }
}

/// A digit two sockets press at once, where the case states one of them
/// alone, is one the listener hears that no one pressed.
#[test]
fn a_digit_no_one_may_press_is_one_too_many() {
    let media = json!({
        "streams": [
            pressing(talk("A", ("s7", 20), 1000, 1, json!({})), &[(200, 5)]),
            pressing(
                talk("A", ("s7", 20), 400, 9, json!({ "socket": "stray", "expect": { "heard": "nothing" } })),
                &[(100, 7)]
            ),
        ],
        "legs": [{ "leg": "A", "sockets": [{ "name": "stray", "stranger": true }] }]
    });
    let dir = case("digit-extra", &media, None, 1300);
    let (failures, _) = played("digit-extra", &dir, "packets");
    assert_eq!(tags(&failures), ["media-event-extra"], "{failures:#?}");
    assert_eq!(failures[0]["digit"], json!(7));
}

/// A digit the system's description kept from being sent is lost, and so is
/// one the talk after cut off.
#[test]
fn a_digit_stated_and_never_sent_is_lost() {
    let one = pressing(talk("A", ("s7", 20), 1000, 1, json!({})), &[(200, 1)]);
    let dir = case("digit-shut", &json!({ "streams": [one] }), None, 1300);
    restating(&dir, "answer.sdp", "a=inactive", None);
    let (failures, _) = played("digit-shut", &dir, "packets");
    assert_eq!(tags(&failures), ["media-lost", "media-event-lost"], "{failures:#?}");
    let cut = json!({ "streams": [
        pressing(talk("A", ("s7", 20), 1000, 1, json!({})), &[(800, 1)]),
        talk("A", ("s7", 420), 600, 2, json!({})),
    ] });
    let dir = case("digit-cut", &cut, None, 1300);
    let (failures, _) = played("digit-cut", &dir, "packets");
    assert_eq!(tags(&failures), ["media-event-lost"], "{failures:#?}");
}
