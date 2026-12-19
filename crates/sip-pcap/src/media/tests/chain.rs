//! A call's chain as screening reads it: an element that relays the media
//! and keeps the Call-ID and the tags, its pair dated from the earlier of
//! its two statements; a proxy's hop, whose exchanges copy the hop before
//! it, read into no session of its own, before a relay as alone; a fork
//! whose one branch states a description, paired with that branch only; a
//! proxy behind the relay that forks, its early dialog not in force read
//! aside on the forking hop, which leaves the relay's pairs as one branch
//! alone gives them, also where the relay states that dialog to the caller
//! at a port of its own.

use std::collections::BTreeMap;

use rtp_rules::{Elements, Fitness, Kind};

use super::super::chain::chain;
use super::super::{pairs, sessions};
use super::*;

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
    assert_eq!(signalled, Signalled::Read);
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
    assert_eq!(signalled, Signalled::Read, "the copy's hop leaves the first hop's session");
    assert_eq!(verdicts.len(), 2, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(!verdict.pass_through, "no element relays {flow:?}");
        assert!(!verdict.counts.contains_key(&Kind::PassThroughInvented));
    }
}

/// The proxy of the test before stands between alice and the relay of the
/// first test: its far hop copies the relay's port toward alice from the
/// near one. Read once, the port is one live session's; read on both hops,
/// two sessions would state it at once and alice's stream to it would
/// screen as shared.
#[test]
fn a_proxys_copy_of_a_relays_port_is_read_once() {
    let (proxy_in, proxy_out) = ("203.0.113.5:5060", "203.0.113.5:5070");
    let offer = invite("proxied-relay", &sdp("alice", "192.0.2.10", 49170));
    let toward_alice = ok("proxied-relay", &sdp("element", "203.0.113.1", 30000));
    let mut datagrams = vec![
        dg(1_000_000, ALICE_SIP, proxy_in, &offer),
        dg(1_001_000, proxy_out, ELEMENT_SIP, &offer),
        dg(
            1_002_000,
            ELEMENT_OUT,
            BOB_SIP,
            &invite("proxied-relay", &sdp("element", "203.0.113.1", 30002)),
        ),
        dg(
            1_005_000,
            BOB_SIP,
            ELEMENT_OUT,
            &ok("proxied-relay", &sdp("bob", "198.51.100.20", 5004)),
        ),
        dg(1_006_000, ELEMENT_SIP, proxy_out, &toward_alice),
        dg(1_007_000, proxy_in, ALICE_SIP, &toward_alice),
    ];
    for seq in 1..=4u16 {
        let t_us = 1_010_000 + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(t_us, ALICE_RTP, SIDE_A, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 1_000, SIDE_B, BOB_RTP, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 5_000, BOB_RTP, SIDE_B, BOB_SSRC, seq));
        datagrams.push(packet(t_us + 6_000, SIDE_A, ALICE_RTP, BOB_SSRC, seq));
    }
    let (flows, verdicts, signalled) = screened(&datagrams);
    assert_eq!((flows.legs.len(), flows.legs[0].hops.len()), (1, 3), "one Call-ID, three hops");
    assert_eq!(signalled, Signalled::Read);
    assert_eq!(verdicts.len(), 4, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(verdict.pass_through, "the relay's pair names {flow:?}");
    }
}

/// The element of the first test forks alice's call, keeping the Call-ID:
/// it offers bob [`SIDE_B`] and carol another port of its own; carol
/// rings with a 183 that states nothing, bob answers. The step between the
/// two branches is no relay, so the only pair is the element's toward bob,
/// and every stream is fit.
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
    assert_eq!(signalled, Signalled::Read);
    assert_eq!(verdicts.len(), 4, "{verdicts:?}");
    for (flow, verdict) in &verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
        assert!(verdict.pass_through, "the element's pair toward bob names {flow:?}");
    }
}

const PROXY_IN: &str = "203.0.113.5:5060";
const PROXY_OUT: &str = "203.0.113.5:5070";
const CAROL_SIP: &str = "198.51.100.30:5060";
const CAROL_RTP: &str = "198.51.100.30:5006";
const CAROL_SSRC: u32 = 0x0ca2_0100;

/// `message` with a `P-Early-Media: sendrecv` header.
fn claiming(message: &[u8]) -> Vec<u8> {
    let typed = "Content-Type: application/sdp\r\n";
    rewritten(message, &[(typed, &format!("P-Early-Media: sendrecv\r\n{typed}"))])
}

/// The relay at 203.0.113.1 keeps the Call-ID and the tags and offers
/// [`SIDE_B`] to a proxy at 203.0.113.5, which forwards the INVITE
/// unchanged to bob and, `with_carol`, to carol. Bob's 183 claims early
/// media; carol's, later, claims nothing: on the forking hop it stands
/// aside. Bob speaks to [`SIDE_B`], which the relay forwards to alice, and
/// alice to [`SIDE_A`], forwarded to bob; carol speaks under her own answer
/// and the relay drops it. Bob's 200 ends it.
fn forked_behind_the_relay(with_carol: bool) -> Vec<Datagram> {
    let offer = invite("forked-behind", &sdp("element", "203.0.113.1", 30002));
    let bobs = claiming(&response(
        "forked-behind",
        1,
        "SIP/2.0 183 Session Progress",
        &sdp("bob", "198.51.100.20", 5004),
    ));
    let to_alice = claiming(&response(
        "forked-behind",
        1,
        "SIP/2.0 183 Session Progress",
        &sdp("element", "203.0.113.1", 30000),
    ));
    let mut datagrams = vec![
        dg(
            1_000_000,
            ALICE_SIP,
            ELEMENT_SIP,
            &invite("forked-behind", &sdp("alice", "192.0.2.10", 49170)),
        ),
        dg(1_002_000, ELEMENT_OUT, PROXY_IN, &offer),
        dg(1_003_000, PROXY_OUT, BOB_SIP, &offer),
        dg(1_005_000, BOB_SIP, PROXY_OUT, &bobs),
        dg(1_006_000, PROXY_IN, ELEMENT_OUT, &bobs),
        dg(1_007_000, ELEMENT_SIP, ALICE_SIP, &to_alice),
    ];
    if with_carol {
        let carols = rewritten(
            &response(
                "forked-behind",
                1,
                "SIP/2.0 183 Session Progress",
                &sdp("carol", "198.51.100.30", 5006),
            ),
            &[("tag=callee", "tag=carol")],
        );
        datagrams.push(dg(1_004_000, PROXY_OUT, CAROL_SIP, &offer));
        datagrams.push(dg(1_008_000, CAROL_SIP, PROXY_OUT, &carols));
        datagrams.push(dg(1_009_000, PROXY_IN, ELEMENT_OUT, &carols));
        datagrams.extend(talk(1_020_000, CAROL_RTP, SIDE_B, CAROL_SSRC, 4));
    }
    for seq in 1..=4u16 {
        let t_us = 1_020_000 + 20_000 * u64::from(seq - 1);
        datagrams.push(packet(t_us + 100, BOB_RTP, SIDE_B, BOB_SSRC, seq));
        datagrams.push(packet(t_us + 1_000, SIDE_A, ALICE_RTP, BOB_SSRC, seq));
        datagrams.push(packet(t_us + 2_000, ALICE_RTP, SIDE_A, ALICE_SSRC, seq));
        datagrams.push(packet(t_us + 3_000, SIDE_B, BOB_RTP, ALICE_SSRC, seq));
    }
    let bobs_ok = ok("forked-behind", &sdp("bob", "198.51.100.20", 5004));
    datagrams.extend([
        dg(1_200_000, BOB_SIP, PROXY_OUT, &bobs_ok),
        dg(1_201_000, PROXY_IN, ELEMENT_OUT, &bobs_ok),
        dg(
            1_202_000,
            ELEMENT_SIP,
            ALICE_SIP,
            &ok("forked-behind", &sdp("element", "203.0.113.1", 30000)),
        ),
    ]);
    datagrams.sort_by_key(|d| d.ts_us);
    datagrams
}

/// The relay's pairs `datagrams` show.
fn relay_pairs(datagrams: &[Datagram]) -> Elements {
    let flows = read(datagrams);
    let [group] = &flows.groups[..] else { panic!("one call: {:?}", flows.groups) };
    let hops = sessions::read(&flows.legs, group).unwrap();
    pairs::elements(&hops, &chain(&flows.legs, group))
}

/// The relay's pairs one branch alone gives: [`SIDE_A`] with [`SIDE_B`],
/// and the RTCP ports above them, from its offer at 1 002 ms.
fn one_branchs_pairs() -> Elements {
    Elements::none().with_pair(at(SIDE_A), at(SIDE_B), 1_002).with_pair(
        at("203.0.113.1:30001"),
        at("203.0.113.1:30003"),
        1_002,
    )
}

/// The forking hop reads carol's early dialog aside, so the relay's pairs
/// are those one branch alone gives, and each stream of alice and bob is
/// judged alike; carol's, under her own answer and dropped by the relay,
/// gates nothing.
#[test]
fn a_fork_behind_the_relay_leaves_its_pairs_as_one_branch_alone_gives_them() {
    let (forked, alone) = (forked_behind_the_relay(true), forked_behind_the_relay(false));
    let expected = one_branchs_pairs();
    assert_eq!(relay_pairs(&alone), expected);
    assert_eq!(relay_pairs(&forked), expected);
    let (_, alone_verdicts, alone_signalled) = screened(&alone);
    let (_, forked_verdicts, forked_signalled) = screened(&forked);
    assert_eq!((alone_signalled, forked_signalled), (Signalled::Read, Signalled::Read));
    let (carols, others): (Vec<_>, Vec<_>) =
        forked_verdicts.into_iter().partition(|(flow, _)| flow.ssrc == Ssrc::new(CAROL_SSRC));
    assert_eq!(others, alone_verdicts);
    assert_eq!(alone_verdicts.len(), 4, "{alone_verdicts:?}");
    for (flow, verdict) in &alone_verdicts {
        assert_eq!(verdict.fitness, Fitness::Fit, "{flow:?}: {:?}", verdict.counts);
    }
    let [(_, carol)] = &carols[..] else { panic!("carol's one stream: {carols:?}") };
    assert_eq!(carol.counts, BTreeMap::from([(Kind::PassThroughDropped, 4)]));
    assert_eq!(carol.fitness, Fitness::FitWithNotes);
}

/// The relay of the test before also relays carol's 183 to alice, at 1 010
/// ms, stating a port of its own for that early dialog (30004): bob's
/// claim keeps his dialog the one alice follows, and carol's stands aside
/// on her hop too. An answer the caller does not follow pairs nothing, so
/// the relay's pairs are still those one branch alone gives.
#[test]
fn an_early_dialog_aside_toward_the_caller_at_a_port_of_its_own_pairs_nothing() {
    let mut forked = forked_behind_the_relay(true);
    let carols_toward_alice = rewritten(
        &response(
            "forked-behind",
            1,
            "SIP/2.0 183 Session Progress",
            &sdp("element", "203.0.113.1", 30004),
        ),
        &[("tag=callee", "tag=carol")],
    );
    forked.push(dg(1_010_000, ELEMENT_SIP, ALICE_SIP, &carols_toward_alice));
    forked.sort_by_key(|d| d.ts_us);
    assert_eq!(relay_pairs(&forked), one_branchs_pairs());
}
