//! A party whose media is secured by SRTP, on the simulated fabric: what its
//! player says and hears is plain, what crosses is not, a packet that does
//! not verify reaches no player, and its keys change at the test's word.

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use rtp_player::{Player, PlayerConfig, SecuredCounts, SecuredEndpoint, SecuredMedia};
use rtp_wire::{PayloadType, RtpHeader, RtpPacket, Seq, Ssrc, Timestamp};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use srtp::{MasterKey, RekeyError, Suite, Unprotector};

use crate::scene::{addr, advance, fabric, ms, ALICE, BOB, HOP, REPORTS};

/// A test key of `suite`, every octet of it `octet`.
fn key(suite: Suite, octet: u8) -> MasterKey {
    let material = [octet; 32];
    MasterKey::new(suite, &material[..suite.key_len()], &material[..suite.salt_len()]).unwrap()
}

const SUITE: Suite = Suite::AeadAes256Gcm;

/// The media of a party that sends under `sends` and hears `hears`.
fn media(suite: Suite, sends: u8, hears: u8) -> SecuredMedia {
    let media = SecuredMedia::new();
    media.send_under(key(suite, sends)).unwrap();
    media.hear_under(key(suite, hears)).unwrap();
    media
}

async fn bare(net: &SimulatedSignalingNetwork, party: &str) -> Box<dyn UdpEndpoint> {
    net.bind_udp(BindUdpOpts::new(addr(party), 1024)).await.unwrap()
}

/// The RTCP address of `party`, the port above its RTP one.
fn above(party: &str) -> String {
    let rtp = addr(party);
    format!("{}:{}", rtp.ip(), rtp.port() + 1)
}

/// A player bound as a pair at `party`, both endpoints secured by `media`.
async fn secured_pair(
    net: &SimulatedSignalingNetwork,
    party: &str,
    media: &SecuredMedia,
) -> Player {
    let rtp = Box::new(media.secure(bare(net, party).await));
    let rtcp = Box::new(media.secure(bare(net, &above(party)).await));
    let config = PlayerConfig::for_address(addr(party)).with_reports(REPORTS, party);
    Player::with_rtcp(rtp, rtcp, config).unwrap()
}

/// Alice's endpoint secured by `media`.
async fn alice(net: &SimulatedSignalingNetwork, media: &SecuredMedia) -> SecuredEndpoint {
    media.secure(bare(net, ALICE).await)
}

/// The payload of every packet [`rtp`] writes.
const PAYLOAD: [u8; 160] = [0xd5; 160];

/// A plain RTP packet numbered `seq`.
fn rtp(seq: u16) -> Vec<u8> {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(0x0c0a_0001),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buffer = [0; 256];
    let len = header.write(&PAYLOAD, &mut buffer).unwrap();
    buffer[..len].to_vec()
}

/// What `endpoint` holds now, read whole.
fn read_all(endpoint: &dyn UdpEndpoint) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| endpoint.try_recv()).map(|packet| packet.raw.to_vec()).collect()
}

#[tokio::test(start_paused = true)]
async fn two_secured_players_hear_each_others_clip_and_reports_under_each_suite() {
    for suite in Suite::ALL {
        let net = fabric();
        let (of_alice, of_bob) = (media(suite, 1, 2), media(suite, 2, 1));
        let alice = secured_pair(&net, ALICE, &of_alice).await;
        let bob = secured_pair(&net, BOB, &of_bob).await;
        let plays = alice.say(reference_clip(ClipName::Alice), addr(BOB));
        advance(ms(2000)).await;
        let sent = plays.await.unwrap();
        advance(HOP * 2).await;
        alice.stop().await;
        advance(HOP).await;
        let heard = bob.stop().await;
        let matched = classify(&heard.pcm, &ClassifyOptions::default()).matched;
        assert_eq!(matched, Some(ClipName::Alice), "{}", suite.name());
        assert_eq!((heard.packets, heard.bytes), (sent.packets, sent.bytes), "plain above");
        assert_eq!((heard.rtcp.sender_reports, heard.rtcp.goodbyes), (3, 1), "{}", suite.name());
        let protected = SecuredCounts { protected: 103, ..SecuredCounts::default() };
        let opened = SecuredCounts { opened: 103, ..SecuredCounts::default() };
        assert_eq!((of_alice.counts(), of_bob.counts()), (protected, opened));
    }
}

#[tokio::test(start_paused = true)]
async fn what_crosses_the_wire_is_the_packet_protected_under_the_partys_key() {
    let net = fabric();
    let bob = bare(&net, BOB).await;
    let alice = alice(&net, &media(SUITE, 1, 2)).await;
    alice.send_to(&rtp(7), addr(BOB)).await.unwrap();
    advance(HOP).await;
    let [crossed] = &mut read_all(&*bob)[..] else { panic!("one packet crosses") };
    assert_eq!(crossed.len(), rtp(7).len() + SUITE.rtp_overhead());
    assert_eq!(crossed[..12], rtp(7)[..12], "the header is in the clear");
    assert!(!crossed.windows(16).any(|run| run == [0xd5; 16]), "the payload is not");
    let mut hears = Unprotector::new(key(SUITE, 1), 1.try_into().unwrap());
    let opened = hears.unprotect_rtp(crossed).unwrap();
    assert_eq!(RtpPacket::parse(opened).unwrap().payload(), PAYLOAD);
}

#[tokio::test(start_paused = true)]
async fn a_packet_that_does_not_verify_is_counted_and_not_delivered() {
    let net = fabric();
    let bob = bare(&net, BOB).await;
    let peer = media(SUITE, 2, 1).secure(bob);
    let of_alice = media(SUITE, 1, 2);
    let alice = alice(&net, &of_alice).await;
    let stranger = media(SUITE, 9, 9).secure(bare(&net, crate::scene::CAROL).await);
    let plain = bare(&net, "192.0.2.31:6000").await;

    peer.send_to(&rtp(1), addr(ALICE)).await.unwrap();
    stranger.send_to(&rtp(2), addr(ALICE)).await.unwrap();
    plain.send_to(&rtp(3), addr(ALICE)).await.unwrap();
    plain.send_to(b"neither RTP nor RTCP", addr(ALICE)).await.unwrap();
    advance(HOP).await;
    assert_eq!(read_all(&alice), [rtp(1)], "the peer's packet alone, plain");
    let counts = SecuredCounts { opened: 1, refused: 3, ..SecuredCounts::default() };
    assert_eq!(of_alice.counts(), counts);
}

#[tokio::test(start_paused = true)]
async fn a_packet_replayed_is_counted_and_delivered_once() {
    let net = fabric();
    let (bob, carol) = (bare(&net, BOB).await, bare(&net, crate::scene::CAROL).await);
    let of_alice = media(SUITE, 1, 2);
    let alice = alice(&net, &of_alice).await;
    let peer = media(SUITE, 2, 1).secure(bob);
    peer.send_to(&rtp(1), carol.local_addr()).await.unwrap();
    advance(HOP).await;
    let crossed = read_all(&*carol).remove(0);
    for _ in 0..2 {
        carol.send_to(&crossed, addr(ALICE)).await.unwrap();
    }
    advance(HOP).await;
    assert_eq!(read_all(&alice), [rtp(1)]);
    let counts = SecuredCounts { opened: 1, replayed: 1, ..SecuredCounts::default() };
    assert_eq!(of_alice.counts(), counts);
}

#[tokio::test(start_paused = true)]
async fn a_party_with_no_key_sends_nothing_and_hears_nothing() {
    let net = fabric();
    let bob = bare(&net, BOB).await;
    let nothing = SecuredMedia::new();
    let alice = alice(&net, &nothing).await;
    assert!(alice.send_to(&rtp(1), addr(BOB)).await.is_err(), "a plain packet would leave");
    bob.send_to(&rtp(2), addr(ALICE)).await.unwrap();
    advance(HOP).await;
    assert_eq!((read_all(&*bob), read_all(&alice)), (vec![], vec![]));
    let counts = SecuredCounts { not_protected: 1, refused: 1, ..SecuredCounts::default() };
    assert_eq!(nothing.counts(), counts);
}

#[tokio::test(start_paused = true)]
async fn a_key_changed_is_heard_at_once_and_what_was_in_flight_under_the_other_too() {
    let net = fabric();
    let (of_alice, of_bob) = (media(SUITE, 1, 2), media(SUITE, 2, 1));
    let alice = alice(&net, &of_alice).await;
    let bob = of_bob.secure(bare(&net, BOB).await);
    alice.send_to(&rtp(1), addr(BOB)).await.unwrap();
    advance(HOP).await;
    assert_eq!(read_all(&bob), [rtp(1)]);

    alice.send_to(&rtp(2), addr(BOB)).await.unwrap();
    of_alice.send_under(key(SUITE, 3)).unwrap();
    alice.send_to(&rtp(3), addr(BOB)).await.unwrap();
    of_bob.hear_under(key(SUITE, 3)).unwrap();
    advance(HOP).await;
    assert_eq!(read_all(&bob), [rtp(2), rtp(3)]);
    let counts = SecuredCounts { opened: 2, opened_by_key_before: 1, ..SecuredCounts::default() };
    assert_eq!(of_bob.counts(), counts);

    of_alice.send_under(key(SUITE, 4)).unwrap();
    alice.send_to(&rtp(4), addr(BOB)).await.unwrap();
    advance(HOP).await;
    assert!(read_all(&bob).is_empty(), "a key bob was not told");
    assert_eq!(of_bob.counts(), SecuredCounts { refused: 1, ..counts });
    assert_eq!(of_alice.send_under(key(SUITE, 1)), Err(RekeyError::SameKey));
}

/// Whether a peer that knows the rollover counter 0 alone hears the packet
/// numbered 40,001 of a party that sent past 65,535 once, after `change`.
async fn heard_from_counter_0(change: impl FnOnce(&SecuredMedia)) -> bool {
    let net = fabric();
    let bob = bare(&net, BOB).await;
    let of_alice = media(SUITE, 1, 2);
    let alice = alice(&net, &of_alice).await;
    for seq in [40_000, 65_000, 10_000, 40_000] {
        alice.send_to(&rtp(seq), addr(BOB)).await.unwrap();
    }
    change(&of_alice);
    alice.send_to(&rtp(40_001), addr(BOB)).await.unwrap();
    advance(HOP).await;
    let mut crossed = read_all(&*bob);
    assert_eq!(crossed.len(), 5);
    let mut hears = Unprotector::new(key(SUITE, 3), 1.try_into().unwrap());
    hears.unprotect_rtp(crossed.last_mut().unwrap()).is_ok()
}

#[tokio::test(start_paused = true)]
async fn a_party_that_moved_starts_its_rollover_counter_again_and_one_that_did_not_goes_on() {
    assert!(heard_from_counter_0(|media| media.send_anew(key(SUITE, 3))).await);
    assert!(!heard_from_counter_0(|media| media.send_under(key(SUITE, 3)).unwrap()).await);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_moved_is_heard_from_rollover_counter_0() {
    let net = fabric();
    let (of_alice, of_bob) = (media(SUITE, 1, 2), media(SUITE, 2, 1));
    let alice = alice(&net, &of_alice).await;
    let bob = of_bob.secure(bare(&net, BOB).await);
    for seq in [40_000, 65_000, 10_000, 40_000] {
        alice.send_to(&rtp(seq), addr(BOB)).await.unwrap();
    }
    advance(HOP).await;
    assert_eq!(read_all(&bob).len(), 4);
    of_alice.send_anew(key(SUITE, 3));
    of_bob.hear_anew(key(SUITE, 3));
    alice.send_to(&rtp(40_001), addr(BOB)).await.unwrap();
    advance(HOP).await;
    assert_eq!(read_all(&bob), [rtp(40_001)]);
    assert_eq!(of_bob.counts(), SecuredCounts { opened: 5, ..SecuredCounts::default() });
}
