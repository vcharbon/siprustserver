//! A capture that misses the start of a call: its media before the first
//! offer and answer the capture shows is not judged against the
//! signalling, and no instant is measured from an answer that is not the
//! call's.

use rtp_rules::{Fitness, Kind};

use super::*;
use crate::doc::SignalledJson;

/// The streams of the one call of `datagrams`: each one's flow, verdict and
/// `after_answer_us` in the flows document, whose call and streams say the
/// start is unseen.
fn judged(datagrams: &[Datagram]) -> Vec<(Flow, StreamScreening, Option<i64>)> {
    let (flows, verdicts, signalled) = screened(datagrams);
    assert_eq!(signalled, Signalled::StartUnseen);
    let [group] = &flows.groups[..] else { panic!("one call") };
    let media = flows.media.document(&flows.legs, group, &|leg| leg).expect("the call's media");
    assert_eq!(media.screening.signalled, SignalledJson::StartUnseen);
    assert_eq!(media.streams.len(), verdicts.len());
    for ((flow, verdict), stream) in verdicts.iter().zip(&media.streams) {
        assert!(verdict.start_unseen && stream.screening.start_unseen, "{flow:?}");
    }
    verdicts
        .into_iter()
        .zip(&media.streams)
        .map(|((flow, verdict), stream)| (flow, verdict, stream.after_answer_us))
        .collect()
}

/// The capture starts in the middle of alice's call with bob: a second of
/// their media both ways, then alice's re-INVITE at 1 500 ms and bob's 200
/// a millisecond later, stating the addresses already in use. Alice also
/// sends from 1 200 ms to a port of bob's no description states: only her
/// packets after bob's 200 are judged so.
#[test]
fn a_call_captured_from_its_middle_is_judged_from_the_first_exchange_it_shows() {
    let stray = "198.51.100.20:7000";
    let mut datagrams = talk(1_000_000, ALICE_RTP, BOB_RTP, ALICE_SSRC, 50);
    datagrams.extend(talk(1_000_500, BOB_RTP, ALICE_RTP, BOB_SSRC, 50));
    datagrams.extend(talk(1_200_000, ALICE_RTP, stray, ALICE_SSRC + 1, 25));
    datagrams.push(dg(
        1_500_000,
        ALICE_SIP,
        BOB_SIP,
        &reinvite("mid-call", 2, &sdp("alice", "192.0.2.10", 49170)),
    ));
    datagrams.push(dg(
        1_501_000,
        BOB_SIP,
        ALICE_SIP,
        &response("mid-call", 2, "SIP/2.0 200 OK", &sdp("bob", "198.51.100.20", 5004)),
    ));
    let streams = judged(&datagrams);
    assert_eq!(streams.len(), 3, "{streams:?}");
    let (strays, talked): (Vec<_>, Vec<_>) =
        streams.iter().partition(|(flow, _, _)| flow.to == at(stray));
    let [(_, astray, _)] = &strays[..] else { panic!("{strays:?}") };
    let after_the_answer = (1_520..=1_680).step_by(20).count();
    let unstated = astray.counts.get(&Kind::AddressUnstated).copied();
    assert_eq!(unstated, Some(u64::try_from(after_the_answer).unwrap()), "{:?}", astray.counts);
    for (flow, verdict, after_answer_us) in &talked {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(!verdict.counts.contains_key(&Kind::BeforeDescription));
        assert_eq!(*after_answer_us, None, "{flow:?}: the re-INVITE's 200 is not the answer");
    }
}

/// Alice's INVITE is lost: the capture starts at bob's 200, whose
/// description answers an offer it never showed, then their media both
/// ways.
#[test]
fn a_call_whose_initial_invite_the_capture_lost_has_no_address_judged() {
    let mut datagrams = vec![dg(
        1_000_000,
        BOB_SIP,
        ALICE_SIP,
        &ok("lost-invite", &sdp("bob", "198.51.100.20", 5004)),
    )];
    datagrams.extend(talk(1_010_000, ALICE_RTP, BOB_RTP, ALICE_SSRC, 20));
    datagrams.extend(talk(1_010_500, BOB_RTP, ALICE_RTP, BOB_SSRC, 20));
    let streams = judged(&datagrams);
    assert_eq!(streams.len(), 2, "{streams:?}");
    for (flow, verdict, after_answer_us) in &streams {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(!verdict.counts.contains_key(&Kind::AddressUnstated));
        assert_eq!(*after_answer_us, None, "{flow:?}: the answer's offer is unseen");
    }
}
