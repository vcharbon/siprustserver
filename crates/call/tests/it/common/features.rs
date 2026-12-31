//! The generator of a route's feature activations, each feature stated or
//! absent on its own.

use call::features::{
    ChargingVectorFeature, Crossing, FeatureActivations, KeepaliveActivation, MediaBeforeAnswer,
    MediaInterfaces, MediaSecurity, MediaSource, MediaSources, PlatformActivations,
    RelayFirst18xStrategy, RelayFirst18xTo180Feature, SessionTimer, SessionTimers, SideSecurity,
    SrtpSuite,
};
use proptest::prelude::*;

use super::{arb_stated_headers, kinds};

pub(super) fn arb_features() -> impl Strategy<Value = FeatureActivations> {
    let platform = (any::<i64>(), any::<i64>(), any::<i64>()).prop_map(
        |(max_duration_ms, interval_sec, max_missed)| PlatformActivations {
            max_duration_ms,
            max_duration_anchor: Default::default(),
            keepalive: KeepaliveActivation { interval_sec, max_missed },
        },
    );
    let strat = prop_oneof![
        Just(RelayFirst18xStrategy::DropSdp),
        Just(RelayFirst18xStrategy::KeepSdp),
        Just(RelayFirst18xStrategy::FakePrack),
        Just(RelayFirst18xStrategy::PromotePemTo200),
    ];
    let messages = prop_oneof![
        Just(call::features::Relay18xMessages::All),
        Just(call::features::Relay18xMessages::First),
        Just(call::features::Relay18xMessages::OnePerValue),
    ];
    let charging = (proptest::option::of("192\\.0\\.2\\.[0-9]{1,3}"), any::<bool>()).prop_map(
        |(generated_at, in_dialog_invites)| ChargingVectorFeature {
            generated_at,
            in_dialog_invites,
        },
    );
    let charged = (
        proptest::option::of(charging),
        proptest::option::of(proptest::collection::vec("[a-z0-9]{1,10}", 0..3)),
        any::<bool>(),
    );
    (
        platform,
        proptest::option::of(proptest::option::of(any::<i64>())),
        proptest::option::of((strat, messages)),
        proptest::option::of(any::<i64>()),
        proptest::option::of(arb_stated_headers()),
        proptest::option::of(proptest::collection::vec("[A-Za-z][A-Za-z-]{0,15}", 0..3)),
        proptest::option::of(kinds::arb_advertisement()),
        charged,
        (arb_media_features(), arb_session_timers()),
    )
        .prop_map(
            |(
                platform,
                refer_depth,
                strategy,
                no_answer,
                stated,
                withheld,
                advert,
                (charging_vector, withhold_option_tags, uncharged_media_legs),
                (
                    (media_sources, media_before_answer, media_interfaces, media_security),
                    session_timers,
                ),
            )| FeatureActivations {
                platform,
                refer: refer_depth
                    .map(|max_chain_depth| call::features::ReferFeature { max_chain_depth }),
                relay_first_18x_to_180: strategy
                    .map(|(strategy, messages)| RelayFirst18xTo180Feature { strategy, messages }),
                no_answer_ms: no_answer,
                advertise_capabilities: advert,
                charging_vector,
                withhold_option_tags,
                stated_headers: stated,
                uncharged_media_legs,
                withhold_on_relayed_provisionals: withheld,
                media_sources,
                media_before_answer,
                media_interfaces,
                session_timers,
                media_security,
            },
        )
}

/// Any session timer a decision states for one side.
pub(super) fn arb_session_timer() -> impl Strategy<Value = SessionTimer> {
    (any::<u32>(), any::<u32>())
        .prop_map(|(interval_sec, min_se_sec)| SessionTimer { interval_sec, min_se_sec })
}

/// The session timers of a route, stated or not, each side on its own.
fn arb_session_timers() -> impl Strategy<Value = Option<SessionTimers>> {
    let side = || proptest::option::of(arb_session_timer());
    proptest::option::of(
        (side(), side()).prop_map(|(caller, callee)| SessionTimers { caller, callee }),
    )
}

/// A route's media sources, what crosses before the answer, relay interfaces
/// and each side's security.
type MediaFeatures = (
    Option<MediaSources>,
    Option<MediaBeforeAnswer>,
    Option<MediaInterfaces>,
    Option<MediaSecurity>,
);

/// The media features of a route, each stated or absent on its own.
fn arb_media_features() -> impl Strategy<Value = MediaFeatures> {
    let source = prop_oneof![Just(MediaSource::Stated), Just(MediaSource::Learned)];
    let crossing = prop_oneof![Just(Crossing::Allowed), Just(Crossing::Withheld)];
    let interface = proptest::option::of("[a-z]{1,8}");
    let suites = proptest::sample::subsequence(SrtpSuite::ALL.to_vec(), 0..=3);
    let security = prop_oneof![
        Just(SideSecurity::Plain),
        suites.prop_map(|suites| SideSecurity::Secured { suites }),
    ];
    (
        proptest::option::of((source.clone(), source))
            .prop_map(|s| s.map(|(caller, callee)| MediaSources { caller, callee })),
        proptest::option::of((crossing.clone(), crossing)).prop_map(|c| {
            c.map(|(from_caller, from_callee)| MediaBeforeAnswer { from_caller, from_callee })
        }),
        proptest::option::of((interface.clone(), interface))
            .prop_map(|i| i.map(|(caller, callee)| MediaInterfaces { caller, callee })),
        proptest::option::of((security.clone(), security))
            .prop_map(|s| s.map(|(caller, callee)| MediaSecurity { caller, callee })),
    )
}
