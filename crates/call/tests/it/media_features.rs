//! A route's media features through the positional codec (ADR-0008): every
//! combination of the media sources, what crosses before the answer and the
//! relay interfaces survives encode→decode, whichever of them a route leaves
//! out, and a route that states none, or states the sources alone, writes the
//! bytes it wrote before the features after them existed.

use crate::common::representative_call;
use call::features::{
    AdvertiseCapabilitiesFeature, ChargingVectorFeature, Crossing, FeatureActivations,
    MediaBeforeAnswer, MediaInterfaces, MediaSource, MediaSources, PlatformActivations,
    ReferFeature, RelayFirst18xTo180Feature, StatedHeaders,
};
use call::{CallBodyCodec, MsgpackCodec};
use serde::Serialize;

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

/// The interfaces are each route's own and named on the wire by side; a
/// route stating none writes nothing of them.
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
    let mut later = representative_call().features.expect("features");
    later.latch_call_lifetime(Some(&standing));
    assert_eq!(later.media_interfaces, None);
}

/// The features as a build wrote them before any media feature but the
/// sources existed: the sources the last field, left off when absent.
#[derive(Serialize)]
struct SourcesLast<'a> {
    platform: &'a PlatformActivations,
    refer: &'a Option<ReferFeature>,
    relay_first_18x_to_180: &'a Option<RelayFirst18xTo180Feature>,
    no_answer_ms: &'a Option<i64>,
    advertise_capabilities: &'a Option<AdvertiseCapabilitiesFeature>,
    charging_vector: &'a Option<ChargingVectorFeature>,
    withhold_option_tags: &'a Option<Vec<String>>,
    stated_headers: &'a Option<StatedHeaders>,
    uncharged_media_legs: &'a bool,
    withhold_on_relayed_provisionals: &'a Option<Vec<String>>,
    #[serde(skip_serializing_if = "unstated")]
    media_sources: &'a Option<MediaSources>,
}

fn unstated(sources: &&Option<MediaSources>) -> bool {
    sources.is_none()
}

impl<'a> SourcesLast<'a> {
    fn of(f: &'a FeatureActivations) -> Self {
        Self {
            platform: &f.platform,
            refer: &f.refer,
            relay_first_18x_to_180: &f.relay_first_18x_to_180,
            no_answer_ms: &f.no_answer_ms,
            advertise_capabilities: &f.advertise_capabilities,
            charging_vector: &f.charging_vector,
            withhold_option_tags: &f.withhold_option_tags,
            stated_headers: &f.stated_headers,
            uncharged_media_legs: &f.uncharged_media_legs,
            withhold_on_relayed_provisionals: &f.withhold_on_relayed_provisionals,
            media_sources: &f.media_sources,
        }
    }
}

/// A route stating no media feature, or the sources alone, writes the
/// features' bytes as a build where the sources were the last field wrote
/// them.
#[test]
fn a_route_stating_no_media_feature_or_the_sources_alone_writes_the_bytes_it_wrote_before() {
    let sources = MediaSources { caller: MediaSource::Stated, callee: MediaSource::Learned };
    for stated in [None, Some(sources)] {
        let mut features = representative_call().features.expect("features");
        features.media_sources = stated;
        features.media_before_answer = None;
        features.media_interfaces = None;
        let written = rmp_serde::to_vec(&features).unwrap();
        let before = rmp_serde::to_vec(&SourcesLast::of(&features)).unwrap();
        assert_eq!(written, before, "sources {stated:?}");
    }
}
