//! The measure purpose's levels against the assert purpose's: every kind
//! keeps its level but the two the measure counts (ADR-0082 §11).

use std::collections::BTreeSet;

use rtp_rules::{Kind, Level, Purpose, Rule};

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
    for kind in Kind::ALL.iter().copied() {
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

/// `Kind::ALL` is declared with the enum: each kind once, in order, and
/// every rule has a kind in it.
#[test]
fn every_kind_is_listed_once_in_order_and_every_rule_has_one() {
    assert!(Kind::ALL.windows(2).all(|pair| pair[0] < pair[1]), "{:?}", Kind::ALL);
    let rules: BTreeSet<&str> = Kind::ALL.iter().map(|k| k.rule().token()).collect();
    assert_eq!(rules.len(), Rule::ALL.len());
}
