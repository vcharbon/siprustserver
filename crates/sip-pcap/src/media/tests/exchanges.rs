//! Screening reads a call's chain one offer/answer exchange at a time: a
//! pair moves only on an answered exchange, a message copied from hop to
//! hop is read where the capture saw it first, an element may copy one
//! exchange and relay the next, and a stream is judged pass-through only
//! while a pair names its port.

use rtp_rules::{Fitness, Kind};

use super::*;

const SIDE_C: &str = "203.0.113.1:30006";

/// The relay of [`super::chain`]'s first test, keeping the Call-ID and the
/// tags: alice's INVITE and the element's 200 at the near hop, the
/// element's INVITE and bob's 200 at the far one.
fn relayed_call(call_id: &str) -> Vec<Datagram> {
    vec![
        dg(1_000_000, ALICE_SIP, ELEMENT_SIP, &invite(call_id, &sdp("alice", "192.0.2.10", 49170))),
        dg(
            1_002_000,
            ELEMENT_OUT,
            BOB_SIP,
            &invite(call_id, &sdp("element", "203.0.113.1", 30002)),
        ),
        dg(1_005_000, BOB_SIP, ELEMENT_OUT, &ok(call_id, &sdp("bob", "198.51.100.20", 5004))),
        dg(1_008_000, ELEMENT_SIP, ALICE_SIP, &ok(call_id, &sdp("element", "203.0.113.1", 30000))),
    ]
}

/// Alice and bob talking through the element's ports `toward_bob` (bob's
/// side) and [`SIDE_A`] (alice's), `count` packets each way from `t_us`,
/// each copied a millisecond after it arrives.
fn through(t_us: u64, toward_bob: &str, count: u16) -> Vec<Datagram> {
    let mut datagrams = Vec::new();
    for seq in 1..=count {
        let at = t_us + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(at, ALICE_RTP, SIDE_A, ALICE_SSRC, seq));
        datagrams.push(packet(at + 1_000, toward_bob, BOB_RTP, ALICE_SSRC, seq));
        datagrams.push(packet(at + 5_000, BOB_RTP, toward_bob, BOB_SSRC, seq));
        datagrams.push(packet(at + 6_000, SIDE_A, ALICE_RTP, BOB_SSRC, seq));
    }
    datagrams
}

/// The element re-offers bob a new port of its own at 1 200 ms and bob
/// refuses it with a 488: the session stays as it was (RFC 3264 §4), and
/// the element goes on relaying through the ports of the first exchange.
#[test]
fn an_elements_refused_reoffer_leaves_its_pair_where_the_answered_exchange_put_it() {
    let mut datagrams = relayed_call("refused");
    datagrams.push(dg(
        1_200_000,
        ELEMENT_OUT,
        BOB_SIP,
        &reinvite("refused", 2, &sdp("element", "203.0.113.1", 30006)),
    ));
    datagrams.push(dg(
        1_201_000,
        BOB_SIP,
        ELEMENT_OUT,
        &response("refused", 2, "SIP/2.0 488 Not Acceptable Here", ""),
    ));
    datagrams.extend(through(1_010_000, SIDE_B, 20));
    let (_, verdicts, _) = screened(&datagrams);
    assert_eq!(verdicts.len(), 4, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(!verdict.counts.contains_key(&Kind::PassThroughCrossed));
    }
}

/// A proxy at 203.0.113.5 takes 7 ms to forward bob's 200, and bob sends
/// 2 ms after he answered: his first packets leave before the proxy's copy
/// of his answer, after the answer itself.
#[test]
fn a_callee_sending_before_a_proxys_copy_of_its_answer_sent_after_its_answer() {
    let (proxy_in, proxy_out) = ("203.0.113.5:5060", "203.0.113.5:5070");
    let offer = invite("slow-proxy", &sdp("alice", "192.0.2.10", 49170));
    let answer = ok("slow-proxy", &sdp("bob", "198.51.100.20", 5004));
    let mut datagrams = vec![
        dg(1_000_000, ALICE_SIP, proxy_in, &offer),
        dg(1_001_000, proxy_out, BOB_SIP, &offer),
        dg(1_005_000, BOB_SIP, proxy_out, &answer),
        dg(1_012_000, proxy_in, ALICE_SIP, &answer),
    ];
    datagrams.extend(talk(1_007_000, BOB_RTP, ALICE_RTP, BOB_SSRC, 10));
    datagrams.extend(talk(1_015_000, ALICE_RTP, BOB_RTP, ALICE_SSRC, 10));
    let (_, verdicts, _) = screened(&datagrams);
    assert_eq!(verdicts.len(), 2, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
    }
}

/// An element keeping the Call-ID and the tags first carries the
/// descriptions unchanged, alice and bob sending to each other; at 1 200
/// ms it re-offers bob [`SIDE_B`], then alice [`SIDE_A`], and relays their
/// media from then on.
#[test]
fn an_element_that_copies_one_exchange_and_relays_the_next_is_judged_on_each() {
    let call_id = "copy-then-relay";
    let offer = invite(call_id, &sdp("alice", "192.0.2.10", 49170));
    let answer = ok(call_id, &sdp("bob", "198.51.100.20", 5004));
    let mut datagrams = vec![
        dg(1_000_000, ALICE_SIP, ELEMENT_SIP, &offer),
        dg(1_001_000, ELEMENT_OUT, BOB_SIP, &offer),
        dg(1_003_000, BOB_SIP, ELEMENT_OUT, &answer),
        dg(1_004_000, ELEMENT_SIP, ALICE_SIP, &answer),
        dg(1_200_000, ELEMENT_OUT, BOB_SIP, &reinvite(call_id, 2, &sdp("e", "203.0.113.1", 30002))),
        dg(
            1_201_000,
            BOB_SIP,
            ELEMENT_OUT,
            &response(call_id, 2, "SIP/2.0 200 OK", &sdp("bob", "198.51.100.20", 5004)),
        ),
        dg(
            1_202_000,
            ELEMENT_SIP,
            ALICE_SIP,
            &callee_reinvite(call_id, &sdp("e", "203.0.113.1", 30000)),
        ),
        dg(
            1_203_000,
            ALICE_SIP,
            ELEMENT_SIP,
            &callee_reinvite_ok(call_id, &sdp("alice", "192.0.2.10", 49170)),
        ),
    ];
    datagrams.extend(talk(1_010_000, ALICE_RTP, BOB_RTP, ALICE_SSRC, 5));
    datagrams.extend(talk(1_010_500, BOB_RTP, ALICE_RTP, BOB_SSRC, 5));
    let relayed: Vec<Datagram> = through(1_210_000, SIDE_B, 10)
        .into_iter()
        .map(|mut d| {
            let ssrc = u32::from_be_bytes(d.payload[8..12].try_into().unwrap());
            d.payload[8..12].copy_from_slice(&(ssrc + 1).to_be_bytes());
            d
        })
        .collect();
    datagrams.extend(relayed);
    let (_, verdicts, _) = screened(&datagrams);
    assert_eq!(verdicts.len(), 6, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        let relayed = [flow.from, flow.to].iter().any(|a| [at(SIDE_A), at(SIDE_B)].contains(a));
        assert_eq!(verdict.pass_through, relayed, "{flow:?}");
    }
}

/// The element moves bob's side to [`SIDE_C`] by an answered re-offer at
/// 1 200 ms; bob, from a new SSRC, goes on sending to [`SIDE_B`], which no
/// pair names from then on.
#[test]
fn a_stream_only_on_a_port_whose_pair_had_ended_is_not_judged_pass_through() {
    let mut datagrams = relayed_call("moved");
    datagrams.push(dg(
        1_200_000,
        ELEMENT_OUT,
        BOB_SIP,
        &reinvite("moved", 2, &sdp("element", "203.0.113.1", 30006)),
    ));
    datagrams.push(dg(
        1_201_000,
        BOB_SIP,
        ELEMENT_OUT,
        &response("moved", 2, "SIP/2.0 200 OK", &sdp("bob", "198.51.100.20", 5004)),
    ));
    datagrams.extend(through(1_010_000, SIDE_B, 9));
    datagrams.extend(through(1_210_000, SIDE_C, 9));
    datagrams.extend(talk(1_215_000, BOB_RTP, SIDE_B, BOB_SSRC + 1, 9));
    let (_, verdicts, _) = screened(&datagrams);
    let stale = flow(BOB_RTP, SIDE_B, BOB_SSRC + 1);
    let (_, verdict) = verdicts.iter().find(|(f, _)| *f == stale).expect("bob's stale stream");
    assert!(!verdict.pass_through, "no pair names {SIDE_B} while it lasts: {:?}", verdict.counts);
    for (flow, verdict) in verdicts.iter().filter(|(f, _)| *f != stale) {
        assert!(verdict.pass_through, "{flow:?}");
    }
}
