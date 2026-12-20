//! Lint of `media` (§12), on the base document of [`super::lint`]: a stream
//! names a declared leg, a start step of that leg, a call group of the case,
//! and instants within its span; the document refuses a field it does not
//! model.

use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires};

const RULES: [&str; 4] = [
    "media/leg-unknown",
    "media/start-step-unknown",
    "media/start-step-other-leg",
    "media/outside-span",
];

/// Bob's stream toward the system under test on leg B, from step s2 on.
fn stream() -> Value {
    json!({
        "leg": "B", "sender": "peer", "observed": { "group": 0, "stream": 0 },
        "ssrc": 7, "start": { "step": "s2", "after_us": 1_000 },
        "span_us": 40_000, "packets": 3,
        "payload_types": [{ "pt": 8, "packets": 3, "from_us": 0, "until_us": 40_000 }],
        "interval_us_p50": 20_000, "timestamp_step": 160,
        "talkspurts": [{ "from_us": 0, "until_us": 40_000 }]
    })
}

fn with(edit: impl FnOnce(&mut Value)) -> impl FnOnce(&mut Value) {
    move |document: &mut Value| {
        let mut one = stream();
        edit(&mut one);
        document["media"] = json!({ "streams": [one] });
    }
}

#[test]
fn a_stream_on_a_leg_from_a_step_of_it_lints_clean() {
    for rule in RULES.into_iter().chain(["media/group-not-cut", "schema/parse"]) {
        assert_clean(rule, with(|_| {}));
    }
}

#[test]
fn a_stream_names_a_declared_leg() {
    assert_fires("media/leg-unknown", with(|s| s["leg"] = json!("Z")));
}

#[test]
fn a_stream_starts_from_a_step_of_its_own_leg() {
    assert_fires("media/start-step-unknown", with(|s| s["start"]["step"] = json!("s9")));
    assert_fires("media/start-step-other-leg", with(|s| s["start"]["step"] = json!("s1")));
}

#[test]
fn a_captured_stream_is_one_of_the_call_groups_the_case_was_cut_from() {
    let cut = |document: &mut Value| {
        document["case"]["source"] =
            json!({ "capture": "c.pcap.gz", "call_groups": [3], "anonymized": true });
    };
    assert_fires("media/group-not-cut", |d| {
        cut(d);
        with(|_| {})(d);
    });
    assert_clean("media/group-not-cut", |d| {
        cut(d);
        with(|s| s["observed"]["group"] = json!(3))(d);
    });
}

/// A captured case's stream names the flows document's stream it was cut
/// from; an authored case's names none.
#[test]
fn a_captured_stream_names_its_observed_stream_and_an_authored_one_need_not() {
    let unobserved = |s: &mut Value| {
        s.as_object_mut().unwrap().remove("observed");
    };
    assert_fires("media/observed-missing", |d| {
        d["case"]["source"] =
            json!({ "capture": "c.pcap.gz", "call_groups": [0], "anonymized": true });
        with(unobserved)(d);
    });
    assert_clean("media/observed-missing", with(unobserved));
    assert_clean("schema/parse", with(unobserved));
}

#[test]
fn every_instant_of_a_stream_lies_within_its_span() {
    assert_fires(
        "media/outside-span",
        with(|s| s["talkspurts"] = json!([{ "from_us": 0, "until_us": 40_001 }])),
    );
    assert_fires("media/outside-span", with(|s| s["payload_types"][0]["from_us"] = json!(40_001)));
}

#[test]
fn a_stream_states_no_field_the_document_does_not_model() {
    assert_fires("schema/parse", with(|s| s["src"] = json!("192.0.2.1:4000")));
    assert_fires("schema/parse", |d| d["media"] = json!({ "profiles": {} }));
}

/// An authored stream from step `step`, played as `play` states, on a
/// document whose leg B holds the sockets `moved` and `stray`.
fn authored(step: &'static str, play: Value) -> impl FnOnce(&mut Value) {
    move |document: &mut Value| {
        let mut one = stream();
        one.as_object_mut().unwrap().remove("observed");
        let mut two = one.clone();
        two["start"]["step"] = json!(step);
        two["play"] = play;
        document["media"] = json!({
            "streams": [one, two],
            "legs": [
                { "leg": "A", "clean_numbering": true, "sockets": [{ "name": "new" }] },
                { "leg": "B", "sockets": [{ "name": "moved" }, { "name": "stray", "stranger": true }] }
            ]
        });
    }
}

#[test]
fn an_authored_stream_plays_from_a_declared_socket_in_an_earlier_numbering() {
    let play = json!({
        "socket": "moved", "beside": true, "marker": false,
        "continues": { "timestamp_leap_us": -60_000_000, "sequence_leap": 100 },
        "expect": { "heard": "nothing", "on": "new" }
    });
    for rule in ["schema/parse", "media/socket-unknown", "media/continues-nothing"] {
        assert_clean(rule, authored("s2", play.clone()));
    }
    assert_clean("media/start-step-other-leg", authored("s1", json!({})));
    assert_fires("media/socket-unknown", authored("s2", json!({ "socket": "new" })));
    let own = json!({ "expect": { "heard": "all", "on": "moved" } });
    assert_fires("media/socket-unknown", authored("s2", own));
    let legs_own = json!({ "expect": { "heard": "all", "on": "own" } });
    assert_clean("media/socket-unknown", authored("s2", legs_own));
    assert_fires("media/continues-nothing", |d| {
        authored("s2", json!({ "continues": {} }))(d);
        d["media"]["streams"][1]["ssrc"] = json!(8);
    });
}

#[test]
fn a_legs_media_is_stated_once_with_each_socket_named_once() {
    assert_fires("media/leg-twice", |d| {
        authored("s2", json!({}))(d);
        d["media"]["legs"][1]["leg"] = json!("A");
    });
    assert_fires("media/socket-twice", |d| {
        authored("s2", json!({}))(d);
        d["media"]["legs"][1]["sockets"][1]["name"] = json!("moved");
    });
    assert_fires("media/socket-twice", |d| {
        authored("s2", json!({}))(d);
        d["media"]["legs"][1]["sockets"][1]["name"] = json!("own");
    });
}

#[test]
fn a_description_states_a_socket_of_its_leg_and_no_strangers() {
    let stating = |socket: &'static str| {
        move |d: &mut Value| {
            authored("s2", json!({}))(d);
            let steps = d["flow"].as_array_mut().unwrap();
            let sent = steps.iter_mut().find(|s| s["op"] == "send").unwrap();
            sent["msg"]["body"] = json!({ "ref": "resources/b.sdp", "socket": socket });
        }
    };
    assert_clean("media/socket-unknown", stating("new"));
    assert_fires("media/socket-unknown", stating("moved"));
    assert_fires("media/stranger-stated", |d| {
        stating("new")(d);
        d["media"]["legs"][0]["sockets"][0]["stranger"] = json!(true);
    });
}

#[test]
fn a_captured_case_states_no_play_and_no_digit() {
    let captured = |edit: fn(&mut Value)| {
        move |d: &mut Value| {
            with(edit)(d);
            d["case"]["origin"] = json!("capture");
        }
    };
    assert_clean("media/authored-only", captured(|_| {}));
    assert_fires("media/authored-only", captured(|s| s["play"] = json!({})));
    assert_fires(
        "media/authored-only",
        captured(|s| s["telephone_events"] = json!([{ "at_us": 0, "packets": 8, "digit": 5 }])),
    );
}
