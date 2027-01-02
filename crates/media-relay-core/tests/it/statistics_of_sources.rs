//! The jitter of a side over its sources.

use media_relay_core::{Component, Place, Side};

use crate::support::{addr, at_ms, call, ALICE, SESSION};

/// Alice's first source is on time; her second sends its third packet 10 ms late
/// (RFC 3550 appendix A.8: 1210 µs at the next).
#[test]
fn the_highest_jitter_of_a_side_is_its_worst_sources() {
    let mut relay = call().0;
    let place = Place { session: SESSION, side: Side::A, component: Component::Rtp };
    for (ssrc, read_ms) in [(1_u32, &[0, 20][..]), (7, &[1_000, 1_020, 1_050, 1_060])] {
        for (n, ms) in (0_u16..).zip(read_ms) {
            let mut packet = vec![0x80, 0];
            packet.extend(n.to_be_bytes());
            packet.extend((160 * u32::from(n)).to_be_bytes());
            packet.extend(ssrc.to_be_bytes());
            relay.media.cross(place, addr(ALICE), &packet, &mut Vec::new(), at_ms(*ms));
        }
    }
    let rtp = relay.query(SESSION).unwrap().side(Side::A).unwrap().statistics.rtp();
    assert_eq!(rtp.jitter.map(|of_both| of_both.highest_us), Some(1_210));
}
