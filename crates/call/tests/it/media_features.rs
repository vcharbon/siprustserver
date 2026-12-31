//! A route's media features through the positional codec (ADR-0008): every
//! combination of the media sources, what crosses before the answer, the
//! relay interfaces and each side's security survives encode→decode, whichever of them a route leaves
//! out, and the features each record of `media_features/records.hex` carries
//! decode to the features its line names and encode to the bytes the record
//! holds them in. In JSON a route's
//! features name their fields: each of `media_features/features.jsonl`
//! reads back and writes again to itself.

use crate::common::representative_call;
use call::features::{
    Crossing, FeatureActivations, MediaBeforeAnswer, MediaInterfaces, MediaSecurity, MediaSource,
    MediaSources, SideSecurity, SrtpSuite,
};
use call::{CallBodyCodec, MsgpackCodec};
use serde::de::IgnoredAny;
use serde::Deserialize;

/// Each combination of the media sources, what crosses before the answer,
/// the relay interfaces and each side's security, stated or not, decodes to the call encoded.
#[test]
fn every_combination_of_the_media_features_round_trips() {
    let codec = MsgpackCodec::new();
    let sources = MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated };
    let before =
        MediaBeforeAnswer { from_caller: Crossing::Withheld, from_callee: Crossing::Allowed };
    let interfaces = MediaInterfaces { caller: Some("inner".into()), callee: Some("outer".into()) };
    let suites = vec![SrtpSuite::AeadAes256Gcm, SrtpSuite::AesCm128HmacSha1_80];
    let security =
        MediaSecurity { caller: SideSecurity::Plain, callee: SideSecurity::Secured { suites } };
    for stated in 0..16u8 {
        let (sources_on, before_on, interfaces_on, security_on) =
            (stated & 1 != 0, stated & 2 != 0, stated & 4 != 0, stated & 8 != 0);
        let mut call = representative_call();
        let features = call.features.as_mut().expect("the representative call has features");
        features.media_sources = sources_on.then_some(sources);
        features.media_before_answer = before_on.then_some(before);
        features.media_interfaces = interfaces_on.then(|| interfaces.clone());
        features.media_security = security_on.then(|| security.clone());
        let named = format!(
            "sources {sources_on}, before {before_on}, interfaces {interfaces_on}, \
             security {security_on}"
        );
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

/// The position of `Call::features` in a call's positional record.
const FEATURES_AT: usize = 20;

/// The length of the msgpack array header `record` starts with.
fn array_header_len(record: &[u8]) -> usize {
    match record.first() {
        Some(0x90..=0x9f) => 1,
        Some(0xdc) => 3,
        Some(0xdd) => 5,
        other => panic!("a call record is an array, not a record starting {other:x?}"),
    }
}

/// The route's features a call record carries at [`FEATURES_AT`], and the
/// bytes of the record they are read from: the record's other fields are
/// skipped whatever their shape, so a record an earlier call model wrote is
/// read for its features alone.
fn features_of_record(record: &[u8]) -> (Option<FeatureActivations>, &[u8]) {
    let mut rest = &record[array_header_len(record)..];
    for at in 0..FEATURES_AT {
        let skipped = IgnoredAny::deserialize(&mut rmp_serde::Deserializer::new(&mut rest));
        skipped.unwrap_or_else(|e| panic!("field {at} of the record: {e}"));
    }
    let start = record.len() - rest.len();
    let features =
        Option::<FeatureActivations>::deserialize(&mut rmp_serde::Deserializer::new(&mut rest))
            .unwrap_or_else(|e| panic!("the record's features: {e}"));
    let end = record.len() - rest.len();
    (features, &record[start..end])
}

/// A call this build writes is read at [`FEATURES_AT`] for its own features,
/// held in the bytes their own encoding makes.
#[test]
fn a_record_this_build_writes_carries_its_features_where_the_records_are_read() {
    let call = representative_call();
    let bytes = MsgpackCodec::new().encode(&call).unwrap();
    let (read, held) = features_of_record(&bytes);
    assert_eq!(read.as_ref(), call.features.as_deref());
    assert_eq!(held, rmp_serde::to_vec(&call.features).unwrap());
}

/// Each record's features decode to the media features its line names and
/// encode back to the bytes the record holds them in, where it holds them.
#[test]
fn each_record_decodes_to_the_media_features_it_names_and_encodes_to_its_own_bytes() {
    for line in RECORDS.lines() {
        let (shape, kind, hexed) = fields(line);
        let bytes = unhex(hexed);
        let (features, held) = features_of_record(&bytes);
        assert_eq!(
            media_kind(features.as_ref().expect("each record has features")),
            kind,
            "{shape}"
        );
        let written = rmp_serde::to_vec(&features).unwrap();
        assert!(held == written.as_slice(), "{shape} {kind}: other bytes");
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
