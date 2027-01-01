//! What crosses a session with a secured side.

use media_relay_core::{Component, Direction, DropReason, FarAddress, Flow, Side, Unsealed};
use srtp::Suite;

use super::scene::{bob, key, rtcp, rtp, Heard, Party, Scene, TAG};
use crate::support::{
    addr, at_ms, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, FIRST_PORT, SESSION,
};

const SSRC: u32 = 0x1111;

#[test]
fn a_secured_side_opens_what_arrives_and_seals_what_leaves() {
    for suite in Suite::ALL {
        let (mut scene, mut alice) = Scene::alice_secured(suite);

        let said = rtp(SSRC, 100, 1);
        let sealed = alice.sealed(&said);
        let heard = scene.crosses(Side::A, ALICE, &sealed, 20);
        let clear = Heard { from: FIRST_PORT + 2, to: addr(BOB_STATED), bytes: said.clone() };
        assert_eq!(heard, clear, "{suite:?}: bob hears alice in the clear");

        let answered = rtp(0x2222, 900, 2);
        let heard = scene.crosses(Side::B, BOB_STATED, &answered, 40);
        assert_eq!((heard.from, heard.to), (FIRST_PORT, addr(ALICE)), "{suite:?}");
        assert_eq!(heard.bytes.len(), answered.len() + suite.rtp_overhead(), "{suite:?}");
        assert_eq!(alice.opened(&heard.bytes), answered, "{suite:?}: alice opens bob's");

        let report = scene.report();
        let (a, b) = (report.a.unwrap().counters, report.b.unwrap().counters);
        let wire = (said.len() + suite.rtp_overhead()) as u64;
        assert_eq!((a.received.packets, a.received.bytes), (1, wire), "{suite:?}");
        assert_eq!((a.sent.packets, a.sent.bytes), (1, wire), "{suite:?}");
        assert_eq!((b.received.bytes, b.sent.bytes), (said.len() as u64, said.len() as u64));
    }
}

/// Each side has keys of its own, and a suite of its own.
#[test]
fn two_secured_sides_are_each_under_their_own_keys() {
    let (mut scene, mut alice) = Scene::alice_secured(Suite::AeadAes256Gcm);
    let cm = Suite::AesCm128HmacSha1_80;
    scene.secure(Side::B, [(TAG, key(cm, 11))]);
    scene.state(Side::B, bob(), TAG, &key(cm, 12), 0).unwrap();
    let mut bob = Party::new(cm, 12, 11);

    let said = rtp(SSRC, 100, 1);
    let heard = scene.crosses(Side::A, ALICE, &alice.sealed(&said), 20);
    assert_eq!(bob.opened(&heard.bytes), said);
    let answered = rtp(SSRC, 100, 2);
    let heard = scene.crosses(Side::B, BOB_STATED, &bob.sealed(&answered), 40);
    assert_eq!(alice.opened(&heard.bytes), answered);
}

#[test]
fn rtcp_crosses_on_its_own_port_and_on_the_one_of_rtp() {
    for (component, from, src) in
        [(Component::Rtcp, FIRST_PORT + 3, ALICE_RTCP), (Component::Rtp, FIRST_PORT + 2, ALICE)]
    {
        let (mut scene, mut alice) = Scene::alice_secured(Suite::AeadAes128Gcm);
        let report = rtcp(SSRC, 1);
        let sealed = alice.sealed(&report);
        let queued = scene.decided((Side::A, component), src, &sealed, at_ms(20)).unwrap();
        let heard = scene.left(queued).unwrap();
        let to = addr(if component == Component::Rtp { BOB_STATED } else { BOB_STATED_RTCP });
        assert_eq!(heard, Heard { from, to, bytes: report });

        let back = rtcp(0x2222, 2);
        let src = if component == Component::Rtp { BOB_STATED } else { BOB_STATED_RTCP };
        let queued = scene.decided((Side::B, component), src, &back, at_ms(40)).unwrap();
        let mut heard = scene.left(queued).unwrap().bytes;
        assert_eq!(alice.opens.unprotect_rtcp(&mut heard).unwrap(), back);
    }
}

/// A party on hold receives no RTP and goes on receiving RTCP, on the port the
/// two share too (RFC 3264 §5.1); what is withheld keeps its source's counter.
#[test]
fn a_held_party_receives_rtcp_and_the_rollover_goes_on_under_the_hold() {
    let suite = Suite::AeadAes256Gcm;
    let (mut scene, mut alice) = Scene::alice_secured(suite);
    let held = bob().with_direction(Direction::SendOnly);
    scene.media.expect_far(SESSION, Side::B, held, at_ms(0)).unwrap();

    let sealed = alice.sealed(&rtcp(SSRC, 1));
    assert_eq!(scene.crosses(Side::A, ALICE, &sealed, 20).bytes, rtcp(SSRC, 1));
    for (ms, seq) in [(40, 20_000), (60, 50_000), (80, 10_000), (100, 42_000)] {
        let sealed = alice.sealed(&rtp(SSRC, seq, ms));
        assert_eq!(scene.refusal(Side::A, ALICE, &sealed, ms), DropReason::Withheld);
    }

    scene.media.expect_far(SESSION, Side::B, bob(), at_ms(120)).unwrap();
    let said = rtp(SSRC, 5_000, 9);
    let sealed = alice.sealed(&said);
    assert_eq!(scene.crosses(Side::A, ALICE, &sealed, 140).bytes, said);
}

#[test]
fn a_closed_side_is_sent_no_rtcp_on_a_shared_port() {
    let (mut scene, _) = Scene::alice_secured(Suite::AeadAes256Gcm);
    let nowhere = FarAddress { rtcp: None, ..FarAddress::new(addr("0.0.0.0:0")) };
    let closed = nowhere.with_direction(Direction::Inactive);
    scene.media.expect_far(SESSION, Side::A, closed, at_ms(20)).unwrap();
    let refused = scene.refusal(Side::B, BOB_STATED, &rtcp(SSRC, 1), 40);
    assert_eq!(refused, DropReason::Withheld);
}

/// A datagram of another protocol (RFC 7983), and RTP cut within its header.
#[test]
fn what_is_no_rtp_reaches_no_secured_party() {
    let (mut scene, _) = Scene::alice_secured(Suite::AeadAes256Gcm);
    let stun = [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
    assert_eq!(scene.refusal(Side::B, BOB_STATED, &stun, 20), DropReason::Malformed);

    let cut = &rtp(SSRC, 1, 1)[..9];
    let queued = scene.decided((Side::B, Component::Rtp), BOB_STATED, cut, at_ms(40)).unwrap();
    assert_eq!(scene.left(queued), Err(Unsealed::Malformed));
    let report = scene.report();
    assert_eq!(report.b.unwrap().counters.dropped_malformed, 1);
    assert_eq!(report.a.unwrap().counters.unsealed.malformed, 1);
    assert_eq!(report.a.unwrap().counters.sent.packets, 0);
}

/// On one port (RFC 5761): by its bytes, and with what protects it.
#[test]
fn rtcp_is_counted_apart_by_its_bytes_where_a_side_is_secured() {
    for suite in Suite::ALL {
        let (mut scene, mut alice) = Scene::alice_secured(suite);
        let [spoken, reported] = [rtp(SSRC, 1, 1), rtcp(SSRC, 1)];
        let [spoken_sealed, reported_sealed] = [&spoken, &reported].map(|sent| alice.sealed(sent));
        scene.crosses(Side::A, ALICE, &spoken_sealed, 20);
        scene.crosses(Side::A, ALICE, &reported_sealed, 30);
        scene.crosses(Side::B, BOB_STATED, &spoken, 40);
        let answered = scene.crosses(Side::B, BOB_STATED, &reported, 50).bytes.len();
        let report = scene.report();
        let [a, b] = [Side::A, Side::B].map(|side| report.side(side).unwrap().counters);
        let one = |bytes: usize| Flow { packets: 1, bytes: bytes as u64 };
        assert_eq!(a.received_rtcp, one(reported_sealed.len()), "{suite:?}");
        assert_eq!(b.sent_rtcp, one(reported.len()), "{suite:?}");
        assert_eq!(b.received_rtcp, one(reported.len()), "{suite:?}");
        assert_eq!(a.sent_rtcp, one(answered), "{suite:?}");
        assert_eq!([a.received, a.sent, b.received, b.sent].map(|all| all.packets), [2; 4]);
    }
}
