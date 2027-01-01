//! A closed side hears no one, a forged source that spells the address it is
//! closed at included.

use media_relay_core::{Direction, DropReason, FarAddress, Side};

use crate::relay::Verdict;
use crate::support::{addr, at_ms, call, state, RTP_LEN, SESSION};

#[test]
fn a_source_that_names_the_closing_address_is_not_heard() {
    for nowhere in ["0.0.0.0:9", "[::]:9"].map(addr) {
        let (mut relay, _, b) = call();
        let closed = FarAddress { rtcp: None, ..FarAddress::new(nowhere) }
            .with_direction(Direction::Inactive);
        state(&mut relay, Side::B, closed, at_ms(10)).unwrap();
        let forged = relay.on_datagram(b.rtp, nowhere, RTP_LEN, at_ms(20));
        assert_eq!(forged, Verdict::Drop(DropReason::StrictSource));
        let side_b = *relay.query(SESSION).unwrap().side(Side::B).unwrap();
        assert_eq!(side_b.counters.received.packets, 0);
    }
}
