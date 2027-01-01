//! What a secured side refuses, and that a refused datagram moves nothing.

use media_relay_core::{Component, DropReason, Side, SideCounters};
use srtp::{Protector, Suite};

use super::scene::{key, rtcp, rtp, sealed_by, Scene};
use crate::support::{at_ms, ALICE, INACTIVITY, MALLORY, SESSION};

const SSRC: u32 = 0x1111;

/// One bit of each byte of an authentic packet flipped in turn, the packet cut
/// at each length, RTP in the clear, and a packet under another key.
fn forgeries(authentic: &[u8], suite: Suite) -> Vec<Vec<u8>> {
    let mut forged: Vec<Vec<u8>> = (0..authentic.len())
        .map(|at| {
            let mut packet = authentic.to_vec();
            packet[at] ^= 0x10;
            packet
        })
        .collect();
    forged.extend((0..authentic.len()).map(|len| authentic[..len].to_vec()));
    let mut another = Protector::new(key(suite, 99), media_relay_core::MAX_SOURCES);
    forged.push(rtp(SSRC, 30_000, 4));
    forged.push(sealed_by(&mut another, &rtp(SSRC, 30_000, 5)));
    forged.push(sealed_by(&mut another, &rtp(0x9999, 1, 6)));
    forged.push(sealed_by(&mut another, &rtcp(SSRC, 7)));
    forged
}

fn refusals(counters: &SideCounters) -> u64 {
    counters.dropped_malformed + counters.dropped_not_authentic + counters.dropped_replayed
}

/// Two sessions hear the same call, one of them forgeries and replays too, from
/// the party's address and from another: to the last packet they send the same
/// bytes to the same places and hold the same state.
#[test]
fn a_refused_datagram_leaves_the_session_as_it_was() {
    for suite in Suite::ALL {
        let (mut flooded, mut alice) = Scene::alice_learned(suite);
        let (mut quiet, _) = Scene::alice_learned(suite);
        let mut refused = 0;
        let mut taken: Vec<Vec<u8>> = Vec::new();
        for (n, seq) in (0..).zip([65_000, 65_535, 3, 2, 30_000, 62_000, 20_000]) {
            let ms = 20 + 20 * n;
            let sealed = alice.sealed(&rtp(SSRC, seq, n));
            let mut hostile = forgeries(&sealed, suite);
            hostile.extend(taken.iter().cloned());
            for (i, packet) in hostile.iter().enumerate() {
                let src = if i % 2 == 0 { MALLORY } else { ALICE };
                let reason = flooded.refusal(Side::A, src, packet, ms);
                assert!(
                    matches!(
                        reason,
                        DropReason::Malformed | DropReason::NotAuthentic | DropReason::Replayed
                    ),
                    "{suite:?}: {reason:?}"
                );
                refused += 1;
            }
            let heard = flooded.crosses(Side::A, ALICE, &sealed, ms);
            assert_eq!(heard, quiet.crosses(Side::A, ALICE, &sealed, ms), "{suite:?}: {seq}");
            assert_eq!(heard.bytes, rtp(SSRC, seq, n), "{suite:?}");
            taken.push(sealed);
        }

        let (mut flooded, quiet) = (flooded.report(), quiet.report());
        let counters = &mut flooded.a.as_mut().unwrap().counters;
        assert_eq!(refusals(counters), refused, "{suite:?}: each is counted once");
        assert!(counters.dropped_replayed > 0 && counters.dropped_malformed > 0);
        (counters.dropped_malformed, counters.dropped_not_authentic) = (0, 0);
        counters.dropped_replayed = 0;
        assert_eq!(flooded, quiet, "{suite:?}");
    }
}

/// A stranger's datagram reaches no cipher at a side whose source is stated: a
/// packet of its party that came from elsewhere is still good from the party.
#[test]
fn a_stated_side_hears_its_stated_address_alone() {
    let (mut scene, mut alice) = Scene::alice_secured(Suite::AeadAes256Gcm);
    let sealed = alice.sealed(&rtp(SSRC, 1, 1));
    assert_eq!(scene.refusal(Side::A, MALLORY, &sealed, 20), DropReason::StrictSource);
    assert_eq!(scene.crosses(Side::A, ALICE, &sealed, 40).bytes, rtp(SSRC, 1, 1));
    assert_eq!(scene.refusal(Side::A, ALICE, &sealed, 60), DropReason::Replayed);
}

#[test]
fn forgeries_hold_off_no_inactivity_notice() {
    let suite = Suite::AeadAes256Gcm;
    let (mut scene, mut alice) = Scene::alice_learned(suite);
    let sealed = alice.sealed(&rtp(SSRC, 1, 1));
    scene.crosses(Side::A, ALICE, &sealed, 1_000);
    let forged = rtp(SSRC, 2, 2);
    for ms in (2_000..31_000).step_by(1_000) {
        scene.refusal(Side::A, ALICE, &forged, ms);
        scene.refusal(Side::A, ALICE, &sealed, ms);
    }
    let due = at_ms(1_000) + INACTIVITY;
    let notice = scene.media.inactive(SESSION, due).expect("nothing authentic came since 1 s");
    assert_eq!(notice.session(), SESSION);
}

/// What a side takes of sources is bounded, and the bound is the key's.
#[test]
fn a_source_past_the_places_of_a_key_is_refused_each_way() {
    let suite = Suite::AeadAes128Gcm;
    let (mut scene, mut alice) = Scene::alice_secured(suite);
    let places = u32::from(media_relay_core::MAX_SOURCES.get());
    for ssrc in 0..places {
        let sealed = alice.sealed(&rtp(ssrc, 1, u64::from(ssrc)));
        scene.crosses(Side::A, ALICE, &sealed, 20);
        let plain = rtp(ssrc, 1, u64::from(ssrc));
        scene.crosses(Side::B, crate::support::BOB_STATED, &plain, 20);
    }
    let mut wider = Protector::new(key(suite, 2), 999.try_into().unwrap());
    let sealed = sealed_by(&mut wider, &rtp(places, 1, 1));
    assert_eq!(scene.refusal(Side::A, ALICE, &sealed, 40), DropReason::KeySpent);

    let plain = rtp(places, 1, 1);
    let bob = crate::support::BOB_STATED;
    let queued = scene.decided((Side::B, Component::Rtp), bob, &plain, at_ms(40)).unwrap();
    assert_eq!(scene.left(queued), Err(media_relay_core::Unsealed::KeySpent));
    assert_eq!(scene.report().a.unwrap().counters.unsealed.key_spent, 1);
}

/// The suites print no key, nor does a session that holds them.
#[test]
fn a_debug_of_the_sessions_shows_no_key() {
    for suite in Suite::ALL {
        let (mut scene, _) = Scene::alice_secured(suite);
        scene.secure(Side::B, [(1, key(suite, 11))]);
        let shown = format!("{:?}", scene.media);
        assert!(shown.contains(&format!("{suite:?}")), "the suites are shown: {shown}");
        for run in ["90, 90", "5a5a", "WlpaWl"] {
            assert!(!shown.contains(run), "{suite:?}: key bytes as {run} in {shown}");
        }
    }
}
