//! A packet of a source heard before allocates nothing on its way through, in
//! the clear or under keys, taken or refused; and the room every source a key
//! has a place for takes is bounded.

use std::net::SocketAddr;
use std::time::Duration;

use alloc_counter::{events_on_this_thread, measure, CountingAlloc};
use media_relay_core::{
    Component, Crossing, DropReason, FarAddress, FarKeys, InterfaceId, MediaSessions, OurKey,
    Place, PortPair, RelayConfig, SessionId, Side, SideCounters, SideSecurity, SideStatistics,
    Unsealed, FOLLOWED_SOURCES, HEARD_KEYS, MAX_SOURCES, PARTY_SOURCES, SENT_SOURCES,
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
        media.open_side(
            ID,
            side,
            PortPair { rtp, rtcp: rtp + 1 }.on(InterfaceId::FIRST),
            Duration::ZERO,
        );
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

/// Each number of `seqs` from A to B, and a copy of it; what the relay opens
/// and seals goes in `room`.
fn carried(
    media: &mut MediaSessions,
    mut party: Option<&mut Protector>,
    room: &mut Vec<u8>,
    (seqs, ms): (&[u16], u64),
) {
    let place = Place { session: ID, side: Side::A, component: Component::Rtp };
    let [src, _] = addresses();
    for (seq, ms) in seqs.iter().zip((ms..).step_by(20)) {
        let now = Duration::from_millis(ms);
        let mut buffer = rtp(*seq);
        let len = match &mut party {
            Some(party) => party.protect_rtp(&mut buffer, LEN).unwrap().len(),
            None => LEN,
        };
        let sent = media.cross(place, src, &buffer[..len], room, now);
        let Crossing::Send { carried, .. } = sent else { panic!("{seq}: {sent:?}") };
        assert_eq!(carried.bytes(&buffer[..len], room).len(), len);
        if party.is_some() {
            let copy = media.cross(place, src, &buffer[..len], room, now);
            assert_eq!(copy, Crossing::Drop(DropReason::Replayed));
        }
    }
}

#[test]
fn a_packet_of_a_known_source_allocates_nothing() {
    let seqs: Vec<u16> = (65_500..=65_535).chain(0..60).collect();
    for secured in [None].into_iter().chain(Suite::ALL.map(Some)) {
        let (mut media, mut room) = (sessions(secured), Vec::new());
        let mut party = secured.map(|suite| Protector::new(key(suite, 11), MAX_SOURCES));
        carried(&mut media, party.as_mut(), &mut room, (&seqs[..1], 0));
        let ((), events) = events_on_this_thread(|| {
            carried(&mut media, party.as_mut(), &mut room, (&seqs[1..], 20));
        });
        assert_eq!(events, 0, "{secured:?}");
    }
}

/// Alice's reports on Bob's source, one block each.
#[test]
fn a_report_read_allocates_nothing() {
    for secured in [None].into_iter().chain(Suite::ALL.map(Some)) {
        let (mut media, mut room) = (sessions(secured), Vec::new());
        let party = |byte| secured.map(|suite| Protector::new(key(suite, byte), MAX_SOURCES));
        let (mut alice, mut bob) = (party(11), party(12));
        let [at_alice, at_bob] = addresses();
        let mut crosses = |side, src, datagram: &[u8]| {
            let place = Place { session: ID, side, component: Component::Rtp };
            let sent = media.cross(place, src, datagram, &mut room, Duration::ZERO);
            assert!(matches!(sent, Crossing::Send { .. }), "{sent:?}");
            media.query(ID).unwrap().a.unwrap().statistics.reported().map(|told| told.samples)
        };
        let mut packet = rtp(1);
        let len = bob.as_mut().map_or(LEN, |bob| bob.protect_rtp(&mut packet, LEN).unwrap().len());
        assert_eq!(crosses(Side::B, at_bob, &packet[..len]), None);
        for highest in 0..10 {
            let mut report = [0; 100];
            report[..12].copy_from_slice(&[0x81, 201, 0, 7, 0, 0, 0, 9, 0x55, 0x55, 0, 1]);
            report[19] = highest;
            let sealed = |alice: &mut Protector| alice.protect_rtcp(&mut report, 32).unwrap().len();
            let len = alice.as_mut().map_or(32, sealed);
            let (counted, events) =
                events_on_this_thread(|| crosses(Side::A, at_alice, &report[..len]));
            assert_eq!(counted, Some(u64::from(highest) + 1), "{secured:?}");
            assert!(highest == 0 || events == 0, "{secured:?}: {events}");
        }
    }
}

/// The first packet of each of more sources than a side follows, and the next.
#[test]
fn a_new_source_in_the_clear_allocates_nothing() {
    let (mut media, mut room) = (sessions(None), Vec::new());
    let place = Place { session: ID, side: Side::A, component: Component::Rtp };
    let [src, _] = addresses();
    let ((), events) = events_on_this_thread(|| {
        for ssrc in 0..2 * FOLLOWED_SOURCES as u8 {
            for seq in 0..2 {
                let mut packet = rtp(seq);
                packet[11] = ssrc;
                let sent = media.cross(place, src, &packet[..LEN], &mut room, Duration::ZERO);
                assert!(matches!(sent, Crossing::Send { .. }));
            }
        }
    });
    assert_eq!(events, 0);
}

/// As many sources as a key of ours seals for, of parties one after the other:
/// what they take, and that one more takes nothing.
#[test]
fn the_sources_of_a_key_of_ours_take_640_kib_at_most() {
    let mut media = sessions(None);
    let suite = Suite::AeadAes256Gcm;
    let granted = vec![OurKey { tag: 1, key: key(suite, 2) }];
    media.secure(ID, Side::B, SideSecurity::Secured(granted)).unwrap();
    let keys = FarKeys { ours: 1, party: &key(suite, 12) };
    let [_, bob] = addresses();
    media.expect_secured_far(ID, Side::B, FarAddress::new(bob), keys, Duration::ZERO).unwrap();

    let place = Place { session: ID, side: Side::A, component: Component::Rtp };
    let mut room = Vec::with_capacity(1_024);
    let mut port = 6_000;
    let mut crosses = |ssrc: u32| {
        if ssrc.is_multiple_of(PARTY_SOURCES as u32) {
            port += 2;
            let far = FarAddress::new(SocketAddr::new([192, 0, 2, 11].into(), port));
            media.expect_far(ID, Side::A, far, Duration::ZERO).unwrap();
        }
        let src = SocketAddr::new([192, 0, 2, 11].into(), port);
        let mut packet = rtp(1);
        packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
        media.cross(place, src, &packet[..LEN], &mut room, Duration::ZERO)
    };
    let places = u32::from(SENT_SOURCES.get());
    let ((), cost) = measure(|| {
        for ssrc in 0..places {
            assert!(matches!(crosses(ssrc), Crossing::Send { .. }), "{ssrc}");
        }
    });
    assert!(cost.bytes < 640 * 1_024, "{} bytes", cost.bytes);
    let (sent, events) = events_on_this_thread(|| crosses(places));
    assert_eq!((sent, events), (Crossing::Unsealed(Unsealed::KeySpent), 0));
}

/// A side under as many party keys as it hears, each of as many sources as one
/// is heard of, and a side of one source.
#[test]
fn the_sources_heard_at_a_side_take_3_5_mib_at_most() {
    let suite = Suite::AeadAes256Gcm;
    let (mut media, cost) = measure(|| sessions(Some(suite)));
    let counted = std::mem::size_of::<SideCounters>() + 2 * std::mem::size_of::<SideStatistics>();
    let session = cost.bytes - counted;
    assert!(session < 16 * 1_024, "two sides under a key each way: {session} bytes");
    let place = Place { session: ID, side: Side::A, component: Component::Rtp };
    let [src, _] = addresses();
    let mut room = Vec::with_capacity(1_024);
    let mut bytes = 0;
    for n in 0..HEARD_KEYS as u8 {
        let party = || key(suite, 50 + n);
        let keys = FarKeys { ours: 1, party: &party() };
        let (stated, cost) = measure(|| {
            media.expect_secured_far(ID, Side::A, FarAddress::new(src), keys, Duration::ZERO)
        });
        stated.unwrap();
        bytes += cost.bytes;
        let mut sends = Protector::new(party(), MAX_SOURCES);
        for ssrc in 0..u32::from(MAX_SOURCES.get()) {
            let mut packet = rtp(1 + u16::from(n));
            packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
            let len = sends.protect_rtp(&mut packet, LEN).unwrap().len();
            let (sent, cost) =
                measure(|| media.cross(place, src, &packet[..len], &mut room, Duration::ZERO));
            assert!(matches!(sent, Crossing::Send { .. }), "key {n}, source {ssrc}");
            bytes += cost.bytes;
        }
    }
    assert!(bytes < 3_584 * 1_024, "{bytes} bytes");
}
