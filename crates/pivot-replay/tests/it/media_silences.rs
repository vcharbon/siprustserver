//! Talks each too short to fail alone and gone one after another (the
//! `media-silent` of `PCAP2TEST_PIVOT_V3.md` §12.2), in the cells of
//! [`media_timeline`](crate::media_timeline): what counts as one silence,
//! and how long it is.

use std::path::Path;

use serde_json::{json, Value};

use crate::media_timeline::{
    both, case, leaving_out_the_payload_type, played, restating, tags, talk,
};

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
    let heard_amid = heard.clone();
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
        ("never-due", vec![gone(1), gone(2)], json!([]), Some(800)),
        ("heard-amid-undue", vec![gone(1), heard_amid, gone(2)], json!([]), None),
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

/// What a party says from its own socket beside the talks of another is a
/// line too: heard, it hides nothing of theirs, and missed with them at
/// once, it is no longer a silence than one.
#[test]
fn what_a_party_says_beside_from_its_own_socket_is_a_line_of_its_own() {
    let unheard = json!({ "heard": "all", "on": "spare" });
    let line = |count: u32, from: u32, play: Value| {
        (0..count).map(move |nth| {
            let after_ms = 20 + 400 * u64::from(nth);
            talk("A", ("s7", after_ms), 400, from + nth, play.clone())
        })
    };
    let main = |count| line(count, 1, json!({ "socket": "new", "expect": unheard }));
    let heard = line(5, 11, json!({ "beside": true }));
    let missed = line(1, 11, json!({ "beside": true, "expect": unheard }));
    let shapes: [(Vec<Value>, Vec<&str>); 2] = [
        (main(5).chain(heard).collect(), vec!["media-silent"]),
        (main(1).chain(missed).collect(), vec![]),
    ];
    for (streams, failed) in shapes {
        let media = json!({
            "streams": streams,
            "legs": [
                { "leg": "B", "sockets": [{ "name": "spare" }] },
                { "leg": "A", "sockets": [{ "name": "new" }] }
            ]
        });
        let dir = case("beside-own", &media, None, 2300);
        let (failures, _) = played("beside-own", &dir, "packets");
        assert_eq!(tags(&failures), failed, "{failures:#?}");
    }
}

/// A talk never played is missed until the next of its line falls due, as
/// one cut short is.
#[test]
fn talks_never_played_that_overlap_are_missed_once() {
    let talks = [20, 120].map(|after_ms| talk("A", ("s7", after_ms), 400, 1, json!({})));
    let dir = case("unplayed-overlap", &json!({ "streams": talks }), None, 1300);
    leaving_out_the_payload_type(&dir);
    let (failures, _) = played("unplayed-overlap", &dir, "packets");
    assert_eq!(tags(&failures), [""; 0], "{failures:#?}");
}

/// A talk the rig cannot play lasts as long as one it can: its last packet
/// is of it.
#[test]
fn a_talk_the_rig_cannot_play_is_missed_to_its_last_packet() {
    let mut stated = talk("A", ("s7", 20), 520, 1, json!({}));
    stated["payload_types"][0]["pt"] = json!(9);
    let dir = case("set-aside", &json!({ "streams": [stated] }), None, 1300);
    let (failures, _) = played("set-aside", &dir, "packets");
    assert_eq!(tags(&failures), ["media-lost"], "{failures:#?}");
    assert_eq!(failures[0]["lost_ms"], json!(520));
}
