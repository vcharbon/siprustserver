//! A changed far address takes effect at once: the former address is a
//! foreign source from the next datagram on, the new one is heard from its
//! first datagram, and the other side's media and RTCP go to the new one.

use media_relay_core::{DropReason, FarAddress, FarChange, Side};

use crate::relay::Verdict;
use crate::support::{
    addr, at_ms, call, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, CAROL, RTCP_LEN, RTP_LEN,
    SESSION,
};

#[test]
fn after_a_far_change_the_former_address_and_another_port_of_the_new_ip_are_dropped() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    let change =
        relay.expect_far(SESSION, Side::A, FarAddress::new(addr(CAROL)), at_ms(25)).unwrap();
    assert_eq!(change, FarChange::Changed);

    let late = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30));
    assert_eq!(late, Verdict::Drop(DropReason::StrictSource), "the former address is foreign");
    let carol = relay.on_datagram(a.rtp, addr(CAROL), RTP_LEN, at_ms(40));
    assert_eq!(carol, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(50));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(CAROL) });
    let other_port = relay.on_datagram(a.rtp, addr("192.0.2.30:62000"), RTP_LEN, at_ms(60));
    assert_eq!(other_port, Verdict::Drop(DropReason::StrictSource), "not the stated port");
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(70));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(CAROL) });

    let side_a = *relay.query(SESSION).unwrap().side(Side::A).unwrap();
    assert_eq!(side_a.counters.dropped_strict_source, 2);
    assert_eq!(side_a.counters.received.packets, 2, "alice before the change, then carol");
}

#[test]
fn after_a_far_change_the_other_sides_rtcp_goes_to_the_new_rtcp_address() {
    let (mut relay, a, b) = call();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(25));
    let moved = addr("192.0.2.11:49180");
    relay.expect_far(SESSION, Side::A, FarAddress::new(moved), at_ms(28)).unwrap();
    relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(30));
    let stale = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(35));
    assert_eq!(stale, Verdict::Drop(DropReason::StrictSource), "the former RTCP address");

    let bob_rtcp = relay.on_datagram(b.rtcp, addr(BOB_STATED_RTCP), RTCP_LEN, at_ms(40));
    assert_eq!(bob_rtcp, Verdict::Forward { from: a.rtcp, to: addr("192.0.2.11:49181") });
}
