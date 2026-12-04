//! How [`FeatureActivations`] is written. The record reads it by position
//! (ADR-0008), so a field left off shifts every field after it: the trailing
//! media features are left off only while every one after them is absent too,
//! and an absent one that precedes a stated one is written as nil. A route
//! that states none of them writes what it wrote before they existed.

use serde::{Serialize, Serializer};

use super::{
    AdvertiseCapabilitiesFeature, ChargingVectorFeature, FeatureActivations, MediaBeforeAnswer,
    MediaInterfaces, MediaSources, PlatformActivations, ReferFeature, RelayFirst18xTo180Feature,
    StatedHeaders,
};

/// [`FeatureActivations`] in the order it is written; an outer `None` is a
/// trailing field left off.
#[derive(Serialize)]
#[serde(rename = "FeatureActivations")]
struct Written<'a> {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    media_sources: Option<&'a Option<MediaSources>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_before_answer: Option<&'a Option<MediaBeforeAnswer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_interfaces: Option<&'a Option<MediaInterfaces>>,
}

impl Serialize for FeatureActivations {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let FeatureActivations {
            platform,
            refer,
            relay_first_18x_to_180,
            no_answer_ms,
            advertise_capabilities,
            charging_vector,
            withhold_option_tags,
            stated_headers,
            uncharged_media_legs,
            withhold_on_relayed_provisionals,
            media_sources,
            media_before_answer,
            media_interfaces,
        } = self;
        let interfaces_written = media_interfaces.is_some();
        let before_answer_written = interfaces_written || media_before_answer.is_some();
        let sources_written = before_answer_written || media_sources.is_some();
        Written {
            platform,
            refer,
            relay_first_18x_to_180,
            no_answer_ms,
            advertise_capabilities,
            charging_vector,
            withhold_option_tags,
            stated_headers,
            uncharged_media_legs,
            withhold_on_relayed_provisionals,
            media_sources: sources_written.then_some(media_sources),
            media_before_answer: before_answer_written.then_some(media_before_answer),
            media_interfaces: interfaces_written.then_some(media_interfaces),
        }
        .serialize(serializer)
    }
}
