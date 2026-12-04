//! Properties over arbitrary input: any records, of any bytes, addresses
//! and instants, are checked without a panic, every RTP record is counted
//! in one screened stream, every packet sent to an element is counted once
//! by its fate and every finding stands at a record's stamp; any script the
//! player plays is checked with no gating finding.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_player_core::{Script, ToneEvent, Verb};
use rtp_rules::{
    check, Checker, Description, Direction, Elements, Ending, Exchange, FlowIn, Instants, Kind,
    Opening, Options, Outcome, Purpose, Session, Signalling,
};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::PayloadType;

use crate::records::{asserted, formats, ms, played, rtp_bytes, Rtp, ALICE, BOB};

fn address() -> impl Strategy<Value = SocketAddr> {
    (0u8..3, 5000u16..5004)
        .prop_map(|(host, port)| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port))
}

fn fate() -> impl Strategy<Value = Fate> {
    prop_oneof![
        Just(Fate::InFlight),
        Just(Fate::Lost),
        Just(Fate::Refused),
        (any::<u64>(), any::<u64>()).prop_map(|(stamp, at_ms)| Fate::Delivered { stamp, at_ms }),
    ]
}

/// RTP of few sources, numbers and payload types, so flows repeat; RTCP
/// and other bytes besides.
fn datagram() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => (0u32..3, any::<u16>(), any::<u32>(), prop_oneof![Just(0u8), Just(8), Just(101), Just(96)], any::<bool>(), vec(any::<u8>(), 0..8))
            .prop_map(|(ssrc, seq, timestamp, payload_type, marker, payload)| {
                rtp_bytes(Rtp { ssrc, seq, timestamp, payload_type, marker }, &payload)
            }),
        1 => (0x80u8..0x84, prop_oneof![Just(200u8), Just(201), Just(202), Just(203)], vec(any::<u8>(), 0..40))
            .prop_map(|(first, packet_type, rest)| [vec![first, packet_type], rest].concat()),
        1 => vec(any::<u8>(), 0..40),
    ]
}

fn record() -> impl Strategy<Value = (u64, Vec<u8>, SocketAddr, SocketAddr, Fate)> {
    (0u64..5000, datagram(), address(), address(), fate())
}

fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![
        Just(Direction::SendRecv),
        Just(Direction::SendOnly),
        Just(Direction::RecvOnly),
        Just(Direction::Inactive),
    ]
}

fn description() -> impl Strategy<Value = Description> {
    let at = || proptest::option::of(address());
    (0u8..3, 0u64..5000, proptest::option::of(0u64..5000), at(), at(), direction()).prop_map(
        |(party, sent_ms, delivered_ms, rtp, rtcp, direction)| Description {
            party: format!("end-{party}"),
            sent_ms,
            delivered_ms,
            rtp,
            rtcp,
            direction,
            payload_types: vec![PayloadType::new(0).unwrap()],
        },
    )
}

fn instants() -> impl Strategy<Value = Instants> {
    (0u64..5000, proptest::option::of(0u64..5000))
        .prop_map(|(sent_ms, delivered_ms)| Instants { sent_ms, delivered_ms })
}

fn exchange() -> impl Strategy<Value = Exchange> {
    let outcome = prop_oneof![
        2 => description().prop_map(Outcome::Answered),
        1 => instants().prop_map(Outcome::Refused),
        1 => Just(Outcome::Pending),
    ];
    let opening =
        prop_oneof![Just(Opening::Offer), Just(Opening::Answer), Just(Opening::Unfollowed)];
    let ending = (0u8..3, instants()).prop_map(|(by, at)| Ending { by: format!("end-{by}"), at });
    let answered = proptest::option::of(instants());
    (description(), outcome, opening, proptest::option::of(ending), answered).prop_map(
        |(offer, outcome, opening, dialog_ended, offer_answered)| Exchange {
            offer,
            outcome,
            opening,
            dialog_ended,
            offer_answered,
        },
    )
}

/// A few sessions over the same few addresses the records use.
fn signalling() -> impl Strategy<Value = Signalling> {
    let ending = (0u8..3, instants()).prop_map(|(by, at)| Ending { by: format!("end-{by}"), at });
    let session = (vec(exchange(), 0..4), proptest::option::of(ending))
        .prop_map(|(exchanges, ended)| Session { exchanges, ended, opening_unseen: false });
    vec(session, 0..3).prop_map(|sessions| Signalling { sessions })
}

/// Ports, some of them paired from an instant.
fn elements() -> impl Strategy<Value = Elements> {
    let pair = (address(), address(), 0u64..5000);
    (vec(address(), 0..3), vec(pair, 0..3)).prop_map(|(ports, pairs)| {
        let elements = ports.into_iter().fold(Elements::none(), Elements::with_port);
        pairs.into_iter().fold(elements, |e, (a, b, from_ms)| e.with_pair(a, b, from_ms))
    })
}

fn verb() -> impl Strategy<Value = Verb> {
    prop_oneof![
        3 => (1usize..2000).prop_map(|n| Verb::Say(vec![0; n])),
        1 => (1u64..600).prop_map(|n| Verb::Silence(ms(n))),
        1 => (0u8..16, 10u64..300).prop_map(|(code, n)| Verb::Event(ToneEvent::new(code, ms(n), 10).unwrap())),
        1 => Just(Verb::Restart),
    ]
}

proptest! {
    #[test]
    fn any_records_are_checked_and_counted(
        raw in vec(record(), 0..200),
        purpose in prop_oneof![Just(Purpose::Screen), Just(Purpose::Assert), Just(Purpose::Measure)],
        signalling in proptest::option::of(signalling()),
        elements in elements(),
    ) {
        let records: Vec<MediaRecord> = raw
            .into_iter()
            .enumerate()
            .map(|(i, (at_ms, bytes, from, to, fate))| MediaRecord {
                stamp: u64::try_from(i).unwrap(),
                at_ms,
                from,
                to,
                seen: Seen::of(&bytes),
                fate,
            })
            .collect();
        let options =Options { purpose, formats: formats(), signalling, elements: elements.clone(), ..Options::assert_exact() };
        let report = check(&MediaTrace::new(records.clone()), options.clone());

        let rtp = records.iter().filter(|r| r.seen.rtp().is_some()).count();
        let screened: u64 = report.screen().iter().map(|s| s.packets).sum();
        prop_assert_eq!(screened, u64::try_from(rtp).unwrap());
        let stamps: BTreeSet<u64> = records.iter().map(|r| r.stamp).collect();
        prop_assert!(report.findings().iter().all(|f| stamps.contains(&f.stamp) && f.count >= 1));
        let to_elements = records.iter().filter(|r| elements.is_port(r.to)).count();
        let sent: u64 = report.forwarding().iter().map(|(_, f)| f.sent).sum();
        prop_assert_eq!(sent, u64::try_from(to_elements).unwrap());
        for (hop, f) in report.forwarding() {
            prop_assert_eq!(f.sent, f.lost + f.refused + f.forwarded + f.not_forwarded, "{:?}", hop);
        }
        let not_forwarded = report.findings().iter().filter(|f| f.kind == Kind::PassThroughNotForwarded);
        let owed_and_kept: BTreeMap<FlowIn, u64> =
            not_forwarded.map(|f| ((f.from, f.to, f.ssrc), f.count)).collect();
        let measured: BTreeMap<FlowIn, u64> =
            report.kept().iter().map(|(flow, k)| (*flow, k.at_start + k.in_middle)).collect();
        prop_assert_eq!(owed_and_kept, measured);
        for (flow, k) in report.kept() {
            prop_assert!(k.longest <= k.in_middle && k.in_middle <= k.past_start, "{:?} {:?}", flow, k);
        }

        let mut fed = Checker::new(options);
        for r in &records {
            fed.feed(r);
        }
        prop_assert_eq!(fed.finish(), report);
    }

    #[test]
    fn any_played_script_is_compliant(verbs in vec(verb(), 1..12)) {
        let script = verbs.into_iter().fold(Script::new(), Script::then);
        let report = asserted(played(script, ms(0), ALICE, BOB));
        let failing: Vec<_> = report.failing().collect();
        prop_assert!(failing.is_empty(), "{:#?}", failing);
    }
}
