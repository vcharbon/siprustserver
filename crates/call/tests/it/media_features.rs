//! A route's media features through the positional codec (ADR-0008): every
//! combination of the media sources, what crosses before the answer and the
//! relay interfaces survives encode→decode, whichever of them a route leaves
//! out, and each record of `media_features/records.hex` decodes to the
//! features its line names and encodes to its own bytes. In JSON a route's
//! features name their fields: each of `media_features/features.jsonl`
//! reads back and writes again to itself.

use crate::common::representative_call;
use call::features::{
    Crossing, FeatureActivations, MediaBeforeAnswer, MediaInterfaces, MediaSource, MediaSources,
};
use call::{CallBodyCodec, MsgpackCodec};

/// Each combination of the media sources, what crosses before the answer and
/// the relay interfaces, stated or not, decodes to the call encoded.
#[test]
fn every_combination_of_the_media_features_round_trips() {
    let codec = MsgpackCodec::new();
    let sources = MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated };
    let before =
        MediaBeforeAnswer { from_caller: Crossing::Withheld, from_callee: Crossing::Allowed };
    let interfaces = MediaInterfaces { caller: Some("inner".into()), callee: Some("outer".into()) };
    for stated in 0..8u8 {
        let (sources_on, before_on, interfaces_on) =
            (stated & 1 != 0, stated & 2 != 0, stated & 4 != 0);
        let mut call = representative_call();
        let features = call.features.as_mut().expect("the representative call has features");
        features.media_sources = sources_on.then_some(sources);
        features.media_before_answer = before_on.then_some(before);
        features.media_interfaces = interfaces_on.then(|| interfaces.clone());
        let named = format!("sources {sources_on}, before {before_on}, interfaces {interfaces_on}");
        let decoded = codec.decode(&codec.encode(&call).unwrap());
        let decoded = decoded.unwrap_or_else(|e| panic!("{named}: {e}"));
        assert_eq!(decoded, call, "{named}");
    }
}

/// Interfaces stated for one side only: the other side decodes as the
/// relay's choice, each side where it was written.
#[test]
fn interfaces_stated_for_one_side_decode_on_that_side_alone() {
    let codec = MsgpackCodec::new();
    for interfaces in [
        MediaInterfaces { caller: Some("inner".into()), callee: None },
        MediaInterfaces { caller: None, callee: Some("outer".into()) },
    ] {
        let mut call = representative_call();
        let features = call.features.as_mut().expect("features");
        features.media_interfaces = Some(interfaces.clone());
        let decoded = codec.decode(&codec.encode(&call).unwrap()).unwrap();
        let read = decoded.features.and_then(|f| f.media_interfaces);
        assert_eq!(read, Some(interfaces));
    }
}

/// The interfaces are each route's own and named in JSON by side; a route
/// stating none writes nothing of them, and one stating them alone writes
/// no other media field.
#[test]
fn the_interfaces_are_each_routes_own_and_absent_when_unstated() {
    let mut standing = representative_call().features.expect("features");
    let unstated = serde_json::to_string(&standing).unwrap();
    assert!(!unstated.contains("media_interfaces"), "{unstated}");
    standing.media_interfaces =
        Some(MediaInterfaces { caller: Some("inner".into()), callee: None });
    let stated = serde_json::to_string(&standing).unwrap();
    let wire = r#""media_interfaces":{"caller":"inner","callee":null}"#;
    assert!(stated.contains(wire), "{stated}");
    for absent in ["media_sources", "media_before_answer"] {
        assert!(!stated.contains(absent), "{absent}: {stated}");
    }
    let mut later = representative_call().features.expect("features");
    later.latch_call_lifetime(Some(&standing));
    assert_eq!(later.media_interfaces, None);
}

/// Call records, one a line: the shape of the call's other features
/// (`minimal`: none stated, `full`: each stated), the media features its
/// route states (`none`, `sources`, `sources-before`), the record in hex.
const RECORDS: &str = include_str!("media_features/records.hex");

/// Each record decodes to the media features its line names and encodes
/// back to its own bytes.
#[test]
fn each_record_decodes_to_the_media_features_it_names_and_encodes_to_its_own_bytes() {
    let codec = MsgpackCodec::new();
    for line in RECORDS.lines() {
        let (shape, kind, hexed) = fields(line);
        let bytes = unhex(hexed);
        let call = codec.decode(&bytes).unwrap_or_else(|e| panic!("{shape} {kind}: {e}"));
        let features = call.features.as_ref().expect("each record has features");
        assert_eq!(media_kind(features), kind, "{shape}");
        assert!(codec.encode(&call).unwrap() == bytes, "{shape} {kind}: other bytes");
    }
}

/// The features' JSON, one a line: the shape and the media features as in
/// [`RECORDS`] (`rep`: the representative call's other features,
/// `full-noaccept-reverts-none`: `full`'s with no accepted type advertised
/// and no earlier statements; `before`: what crosses before the answer
/// alone), the JSON.
const FEATURES_JSON: &str = include_str!("media_features/features.jsonl");

/// Each JSON reads back to the media features its line names and writes
/// again to itself: an absent media field is left out, whichever follows.
#[test]
fn each_features_json_reads_to_the_media_features_it_names_and_writes_to_itself() {
    for line in FEATURES_JSON.lines() {
        let (shape, kind, json) = fields(line);
        let features: FeatureActivations =
            serde_json::from_str(json).unwrap_or_else(|e| panic!("{shape} {kind}: {e}"));
        assert_eq!(media_kind(&features), kind, "{shape}");
        assert_eq!(serde_json::to_string(&features).unwrap(), json, "{shape} {kind}");
    }
}

/// A fixture line's shape, media features and value.
fn fields(line: &str) -> (&str, &str, &str) {
    let mut parts = line.splitn(3, ' ');
    let mut next = || parts.next().expect("a line holds a shape, a kind and a value");
    (next(), next(), next())
}

fn unhex(hexed: &str) -> Vec<u8> {
    let pair = |at: usize| u8::from_str_radix(&hexed[at..at + 2], 16).expect("hex");
    (0..hexed.len()).step_by(2).map(pair).collect()
}

/// The media features `features` states, named as a fixture line names them.
fn media_kind(features: &FeatureActivations) -> &'static str {
    let FeatureActivations { media_sources, media_before_answer, media_interfaces, .. } = features;
    match (media_sources.is_some(), media_before_answer.is_some(), media_interfaces.is_some()) {
        (false, false, false) => "none",
        (true, false, false) => "sources",
        (false, true, false) => "before",
        (true, true, false) => "sources-before",
        (_, _, true) => "interfaces",
    }
}
