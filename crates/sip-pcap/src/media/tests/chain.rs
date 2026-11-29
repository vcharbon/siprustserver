//! A call's chain as screening reads it: an element that relays the media
//! and keeps the Call-ID and the tags, its pair dated from the earlier of
//! its two statements; a proxy's hop, a copy of the hop before it, read
//! into no session of its own; a fork whose one branch states a
//! description, paired with that branch only.

use rtp_rules::{Fitness, Kind};
use rtp_trace::DEFAULT_GAP_MS;

use super::*;
use crate::media::StreamScreening;

const ELEMENT_SIP: &str = "203.0.113.1:5060";
const ELEMENT_OUT: &str = "203.0.113.1:5070";
const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";

/// `ssrc`'s packet `seq` from `src` to `dst` at `t_us`.
fn packet(t_us: u64, src: &str, dst: &str, ssrc: u32, seq: u16) -> Datagram {
    dg(t_us, src, dst, &rtp(ssrc, seq, 8, seq == 1))
}

/// The one call of `datagrams`, screened: each stream's flow and verdict.
fn screened(datagrams: &[Datagram]) -> (Flows, Vec<(Flow, StreamScreening)>, bool) {
    let flows = read(datagrams);
    let [group] = &flows.groups[..] else { panic!("one call: {:?}", flows.groups) };
    let call = flows.media.call(group, DEFAULT_GAP_MS);
    let screening = flows.media.screen(&flows.legs, group, &call);
    let verdicts =
        call.streams.iter().map(|s| s.view.flow).zip(screening.streams.iter().cloned()).collect();
    let signalled = screening.signalled;
    (flows, verdicts, signalled)
}

/// An element that keeps the Call-ID and both tags offers bob [`SIDE_B`]
/// at 1 002 ms; bob answers at 1 005 ms and his first packet reaches
/// [`SIDE_B`] at 1 007 ms, before the element's answer states [`SIDE_A`]
/// to alice at 1 008 ms; it leaves [`SIDE_A`] at 1 009 ms, the next ones a
/// millisecond after they arrive. A relay grants both ports at once, so the
/// pair holds from the earlier statement and every copy out is the faithful
/// copy of a packet in.
#[test]
fn a_relay_keeping_the_call_id_and_the_tags_is_paired_from_its_earlier_statement() {
    let mut datagrams = vec![
        dg(
            1_000_000,
            ALICE_SIP,
            ELEMENT_SIP,
            &invite("kept-both", &sdp("alice", "192.0.2.10", 49170)),
        ),
        dg(
            1_002_000,
            ELEMENT_OUT,
            BOB_SIP,
            &invite("kept-both", &sdp("element", "203.0.113.1", 30002)),
        ),
        dg(1_005_000, BOB_SIP, ELEMENT_OUT, &ok("kept-both", &sdp("bob", "198.51.100.20", 5004))),
        dg(
            1_008_000,
            ELEMENT_SIP,
            ALICE_SIP,
            &ok("kept-both", &sdp("element", "203.0.113.1", 30000)),
        ),
    ];
    for seq in 1..=4u16 {
        let t_us = 1_007_000 + 20_000 * u64::from(seq - 1);
        let held_us = if seq == 1 { 2_000 } else { 1_000 };
        datagrams.push(packet(t_us, BOB_RTP, SIDE_B, BOB_SSRC, seq));
        datagrams.push(packet(t_us + held_us, SIDE_A, ALICE_RTP, BOB_SSRC, seq));
    }
    for seq in 1..=4u16 {
        let t_us = 1_010_000 + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(t_us, ALICE_RTP, SIDE_A, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 1_000, SIDE_B, BOB_RTP, ALICE_SSRC, seq));
    }
    let (flows, verdicts, signalled) = screened(&datagrams);
    assert_eq!((flows.legs.len(), flows.legs[0].hops.len()), (1, 2), "one Call-ID, two hops");
    assert!(signalled);
    assert_eq!(verdicts.len(), 4, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(verdict.pass_through, "the element's pair names {flow:?}");
    }
}

/// A proxy at 203.0.113.5 forwards alice's INVITE and bob's 200 unchanged
/// (same Call-ID, tags and descriptions), and the media goes from alice to
/// bob and back directly: the proxy's second hop is a copy of the first,
/// one session of the call's, and no element relays the media.
#[test]
fn a_proxys_hop_is_a_copy_of_the_hop_before_it_and_no_session_of_its_own() {
    let (proxy_in, proxy_out) = ("203.0.113.5:5060", "203.0.113.5:5070");
    let offer = invite("proxied", &sdp("alice", "192.0.2.10", 49170));
    let answer = ok("proxied", &sdp("bob", "198.51.100.20", 5004));
    let mut datagrams = vec![
        dg(1_000_000, ALICE_SIP, proxy_in, &offer),
        dg(1_001_000, proxy_out, BOB_SIP, &offer),
        dg(1_005_000, BOB_SIP, proxy_out, &answer),
        dg(1_006_000, proxy_in, ALICE_SIP, &answer),
    ];
    for seq in 1..=4u16 {
        let t_us = 1_010_000 + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(t_us, ALICE_RTP, BOB_RTP, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 500, BOB_RTP, ALICE_RTP, BOB_SSRC, seq));
    }
    let (flows, verdicts, signalled) = screened(&datagrams);
    assert_eq!((flows.legs.len(), flows.legs[0].hops.len()), (1, 2), "one Call-ID, two hops");
    assert!(signalled, "the copy's hop leaves the first hop's session in place");
    assert_eq!(verdicts.len(), 2, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(!verdict.pass_through, "no element relays {flow:?}");
        assert!(!verdict.counts.contains_key(&Kind::PassThroughInvented));
    }
}

/// The element of the first test forks alice's call, keeping the Call-ID:
/// it offers bob [`SIDE_B`] and carol another port of its own; carol
/// rings with a 183 that states nothing, bob answers. The step between the
/// two branches is no relay, so the only pair is the element's toward bob,
/// and every stream is fit. A fork whose two branches both state
/// descriptions is not read right (ADR-0074, appendix).
#[test]
fn a_fork_whose_one_branch_states_a_description_pairs_the_element_with_that_branch() {
    let carol_sip = "198.51.100.30:5060";
    let ringing = [
        ("tag=callee", "tag=carol"),
        ("SIP/2.0 200 OK", "SIP/2.0 183 Session Progress"),
        ("Content-Type: application/sdp\r\n", ""),
    ];
    let mut datagrams = vec![
        dg(
            1_000_000,
            ALICE_SIP,
            ELEMENT_SIP,
            &invite("forked", &sdp("alice", "192.0.2.10", 49170)),
        ),
        dg(
            1_002_000,
            ELEMENT_OUT,
            BOB_SIP,
            &invite("forked", &sdp("element", "203.0.113.1", 30002)),
        ),
        dg(
            1_003_000,
            ELEMENT_OUT,
            carol_sip,
            &invite("forked", &sdp("element", "203.0.113.1", 30004)),
        ),
        dg(1_004_000, carol_sip, ELEMENT_OUT, &rewritten(&ok("forked", ""), &ringing)),
        dg(1_005_000, BOB_SIP, ELEMENT_OUT, &ok("forked", &sdp("bob", "198.51.100.20", 5004))),
        dg(1_006_000, ELEMENT_SIP, ALICE_SIP, &ok("forked", &sdp("element", "203.0.113.1", 30000))),
    ];
    for seq in 1..=4u16 {
        let t_us = 1_010_000 + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(t_us, BOB_RTP, SIDE_B, BOB_SSRC, seq));
        datagrams.push(packet(t_us + 1_000, SIDE_A, ALICE_RTP, BOB_SSRC, seq));
        datagrams.push(packet(t_us + 2_000, ALICE_RTP, SIDE_A, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 3_000, SIDE_B, BOB_RTP, ALICE_SSRC, seq));
    }
    let (flows, verdicts, signalled) = screened(&datagrams);
    assert_eq!((flows.legs.len(), flows.legs[0].hops.len()), (1, 3), "one Call-ID, three hops");
    assert!(signalled);
    assert_eq!(verdicts.len(), 4, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(verdict.pass_through, "the element's pair toward bob names {flow:?}");
    }
}
