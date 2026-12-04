//! The measure purpose's levels against the assert purpose's: every kind
//! keeps its level but the two the measure counts (ADR-0072 §11).

use rtp_rules::{Kind, Level, Purpose};

/// Every kind, in the order of its declaration.
const KINDS: [Kind; 33] = [
    Kind::SequenceGap,
    Kind::SequenceLoss,
    Kind::SequenceReordered,
    Kind::SequenceDuplicate,
    Kind::SequenceJump,
    Kind::TimestampStep,
    Kind::MarkerMissing,
    Kind::MarkerInTalkspurt,
    Kind::SsrcChange,
    Kind::SsrcContinues,
    Kind::SsrcInterleaved,
    Kind::EventMarkerMissing,
    Kind::EventStartUnseen,
    Kind::EventMarkerRepeated,
    Kind::EventFinalNotRepeated,
    Kind::RtcpSenderSilent,
    Kind::RtcpPort,
    Kind::PayloadTypeOutside,
    Kind::AddressUnstated,
    Kind::AddressNotInForce,
    Kind::AddressUnpaired,
    Kind::DirectionClosed,
    Kind::BeforeDescription,
    Kind::AfterEnd,
    Kind::PassThroughInvented,
    Kind::PassThroughAltered,
    Kind::PassThroughLate,
    Kind::PassThroughNotForwarded,
    Kind::PassThroughDropped,
    Kind::PassThroughEchoed,
    Kind::PassThroughCrossed,
    Kind::PassThroughUnpaired,
    Kind::PassThroughShared,
];

/// Whether the measure counts `kind` rather than gate it: a packet an
/// element owed and kept, and media before its sender's description. A new
/// kind is placed here before it compiles.
const fn counted_by_the_measure(kind: Kind) -> bool {
    match kind {
        Kind::PassThroughNotForwarded | Kind::BeforeDescription => true,
        Kind::SequenceGap
        | Kind::SequenceLoss
        | Kind::SequenceReordered
        | Kind::SequenceDuplicate
        | Kind::SequenceJump
        | Kind::TimestampStep
        | Kind::MarkerMissing
        | Kind::MarkerInTalkspurt
        | Kind::SsrcChange
        | Kind::SsrcContinues
        | Kind::SsrcInterleaved
        | Kind::EventMarkerMissing
        | Kind::EventStartUnseen
        | Kind::EventMarkerRepeated
        | Kind::EventFinalNotRepeated
        | Kind::RtcpSenderSilent
        | Kind::RtcpPort
        | Kind::PayloadTypeOutside
        | Kind::AddressUnstated
        | Kind::AddressNotInForce
        | Kind::AddressUnpaired
        | Kind::DirectionClosed
        | Kind::AfterEnd
        | Kind::PassThroughInvented
        | Kind::PassThroughAltered
        | Kind::PassThroughLate
        | Kind::PassThroughDropped
        | Kind::PassThroughEchoed
        | Kind::PassThroughCrossed
        | Kind::PassThroughUnpaired
        | Kind::PassThroughShared => false,
    }
}

#[test]
fn the_measure_keeps_every_kinds_level_but_the_two_it_counts() {
    let mut counted = Vec::new();
    for kind in KINDS {
        let (assert, measure) = (kind.level(Purpose::Assert), kind.level(Purpose::Measure));
        assert_eq!(kind.measured(), counted_by_the_measure(kind), "{kind:?}");
        if kind.measured() {
            assert_eq!((assert, measure), (Level::Gate, Level::Advisory), "{kind:?}");
            counted.push(kind);
        } else {
            assert_eq!(measure, assert, "{kind:?}");
        }
    }
    assert_eq!(counted, [Kind::BeforeDescription, Kind::PassThroughNotForwarded]);
}

#[test]
fn the_list_holds_every_kind_once() {
    for (i, kind) in KINDS.iter().enumerate() {
        assert!(!KINDS[..i].contains(kind), "{kind:?} twice");
    }
    let names: std::collections::BTreeSet<&str> =
        KINDS.iter().map(|k| (*k).rule().token()).collect();
    assert_eq!(names.len(), rtp_rules::Rule::ALL.len(), "a rule with no kind listed");
}
