//! A packet of a source heard before allocates nothing on its way through, in
//! the clear or under keys, taken or refused.

use std::net::SocketAddr;
use std::time::Duration;

use alloc_counter::{events_on_this_thread, CountingAlloc};
use media_relay_core::{
    Arrival, Component, DropReason, FarAddress, FarKeys, MediaSessions, OurKey, Place, PortPair,
    RelayConfig, SessionId, Side, SideSecurity, MAX_SOURCES,
};
use srtp::{MasterKey, Protector, Suite};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const ID: SessionId = SessionId(1);
const LEN: usize = 172;

fn key(suite: Suite, byte: u8) -> MasterKey {
    let bytes = [byte; 46];
    MasterKey::new(suite, &bytes[..suite.key_len()], &bytes[..suite.salt_len()]).unwrap()
}

fn rtp(seq: u16) -> [u8; 200] {
    let mut buffer = [0xd5; 200];
    buffer[..12].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 160, 0x55, 0x55, 0, 1]);
    buffer[2..4].copy_from_slice(&seq.to_be_bytes());
    buffer
}

fn addresses() -> [SocketAddr; 2] {
    ["192.0.2.10:49170", "198.51.100.20:5004"].map(|at| at.parse().unwrap())
}

fn sessions(secured: Option<Suite>) -> MediaSessions {
    let relay = "203.0.113.1".parse().unwrap();
    let config = RelayConfig::new(relay, 30_000, 2, Duration::from_secs(30)).unwrap();
    let mut media = MediaSessions::new(config);
    let sides = [(Side::A, 30_000, 1), (Side::B, 30_002, 2)];
    for ((side, rtp, ours), at) in sides.into_iter().zip(addresses()) {
        media.open_side(ID, side, PortPair { rtp, rtcp: rtp + 1 }, Duration::ZERO);
        let far = FarAddress::new(at);
        let Some(suite) = secured else {
            media.expect_far(ID, side, far, Duration::ZERO).unwrap();
            continue;
        };
        let granted = vec![OurKey { tag: 1, key: key(suite, ours) }];
        media.secure(ID, side, SideSecurity::Secured(granted)).unwrap();
        let keys = FarKeys { ours: 1, party: &key(suite, ours + 10) };
        media.expect_secured_far(ID, side, far, keys, Duration::ZERO).unwrap();
    }
    media
}

/// Each number of `seqs` from A to B, and a copy of it.
fn carried(media: &mut MediaSessions, mut party: Option<&mut Protector>, seqs: &[u16], ms: u64) {
    let place = Place { session: ID, side: Side::A, component: Component::Rtp };
    let [src, _] = addresses();
    for (seq, ms) in seqs.iter().zip((ms..).step_by(20)) {
        let now = Duration::from_millis(ms);
        let mut buffer = rtp(*seq);
        let len = match &mut party {
            Some(party) => party.protect_rtp(&mut buffer, LEN).unwrap().len(),
            None => LEN,
        };
        let mut copy = buffer;
        let Arrival::Forward(sent) = media.arrive(place, src, &mut buffer[..len], now) else {
            panic!("{seq} is dropped");
        };
        let left = media.seal(sent.leaving, &mut buffer, sent.len).unwrap();
        assert_eq!(left, len);
        if party.is_some() {
            let copy = media.arrive(place, src, &mut copy[..len], now);
            assert!(matches!(copy, Arrival::Drop(DropReason::Replayed)));
        }
    }
}

#[test]
fn a_packet_of_a_known_source_allocates_nothing() {
    let seqs: Vec<u16> = (65_500..=65_535).chain(0..60).collect();
    for secured in [None].into_iter().chain(Suite::ALL.map(Some)) {
        let mut media = sessions(secured);
        let mut party = secured.map(|suite| Protector::new(key(suite, 11), MAX_SOURCES));
        carried(&mut media, party.as_mut(), &seqs[..1], 0);
        let ((), events) =
            events_on_this_thread(|| carried(&mut media, party.as_mut(), &seqs[1..], 20));
        assert_eq!(events, 0, "{secured:?}");
    }
}
