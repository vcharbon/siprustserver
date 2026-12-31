//! A far address the relay cannot send to is refused, and the side keeps the
//! address it had: one on an IP of the relay's own, whatever the port, where
//! the relay would send into itself, and one on port 0, a disabled stream
//! (RFC 3264 §5.1).

use std::net::SocketAddr;

use media_relay_core::{
    DropReason, ExpectFarError, FarAddress, FarChange, RelayConfig, Side, Verdict,
};

use crate::relay::Relay;
use crate::support::{
    addr, at_ms, call, relay_at, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, CAROL, FIRST_PORT,
    INACTIVITY, RELAY_IP, RTCP_LEN, RTP_LEN, SESSION,
};

/// Alice's RTP from side A's port reaches Bob's stated address, and so the
/// statement of side B is still Bob's.
fn assert_bob_still_hears_alice(relay: &mut Relay, a_rtp: u16, b_rtp: u16) {
    let alice = relay.on_datagram(a_rtp, addr(ALICE), RTP_LEN, at_ms(500));
    assert_eq!(alice, Verdict::Forward { from: b_rtp, to: addr(BOB_STATED) });
}

#[test]
fn sides_stated_as_each_others_relay_ports_are_refused_and_one_frame_is_forwarded_once() {
    let (mut relay, a, b) = call();
    let toward_b = relay.expect_far(SESSION, Side::A, FarAddress::new(relay_at(b.rtp)), at_ms(50));
    assert_eq!(toward_b, Err(ExpectFarError::OwnAddress(relay_at(b.rtp))));
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(100));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });

    let toward_a = relay.expect_far(SESSION, Side::B, FarAddress::new(relay_at(a.rtp)), at_ms(150));
    assert_eq!(toward_a, Err(ExpectFarError::OwnAddress(relay_at(a.rtp))));
    let looped = relay.on_datagram(b.rtp, relay_at(a.rtp), RTP_LEN, at_ms(200));
    assert_eq!(looped, Verdict::Drop(DropReason::StrictSource));

    let report = relay.query(SESSION).unwrap();
    let (side_a, side_b) = (report.side(Side::A).unwrap(), report.side(Side::B).unwrap());
    assert_eq!(side_b.counters.received.packets, 1, "Bob's one frame");
    assert_eq!(side_a.counters.sent.packets, 1, "forwarded once, to Alice");
    assert_eq!(side_b.counters.dropped_strict_source, 1);
    assert_eq!(side_a.stated, Some(FarAddress::new(addr(ALICE))));
    assert_eq!(side_b.stated, Some(FarAddress::new(addr(BOB_STATED))));
    assert_eq!(report.last_activity, at_ms(100));
}

#[test]
fn a_side_stated_as_its_own_rtp_port_is_refused_and_keeps_its_party() {
    let (mut relay, a, b) = call();
    let refused = relay.expect_far(SESSION, Side::B, FarAddress::new(relay_at(b.rtp)), at_ms(50));
    assert_eq!(refused, Err(ExpectFarError::OwnAddress(relay_at(b.rtp))));
    assert_bob_still_hears_alice(&mut relay, a.rtp, b.rtp);
}

#[test]
fn an_rtcp_address_on_the_relay_ip_is_refused_whatever_its_port() {
    let (mut relay, a, b) = call();
    let outside_the_range = relay_at(40001);
    let far = FarAddress { rtcp: Some(outside_the_range), ..FarAddress::new(addr(CAROL)) };
    assert_eq!(
        relay.expect_far(SESSION, Side::B, far, at_ms(50)),
        Err(ExpectFarError::OwnAddress(outside_the_range))
    );
    assert_bob_still_hears_alice(&mut relay, a.rtp, b.rtp);
    let rtcp = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(600));
    assert_eq!(rtcp, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
}

#[test]
fn an_ipv4_mapped_spelling_of_the_relay_ip_is_refused() {
    let (mut relay, a, b) = call();
    let mapped: SocketAddr = format!("[::ffff:{RELAY_IP}]:{}", b.rtp).parse().unwrap();
    let refused = relay.expect_far(SESSION, Side::A, FarAddress::new(mapped), at_ms(50));
    assert_eq!(refused, Err(ExpectFarError::OwnAddress(mapped)));
    let bob = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(100));
    assert_eq!(bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
}

#[test]
fn an_ip_added_to_the_relays_own_is_refused() {
    let advertised = "203.0.113.2".parse().unwrap();
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 4, INACTIVITY).unwrap();
    let mut relay = Relay::new(config.with_own_ip(advertised));
    relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    let far = SocketAddr::new(advertised, 49170);
    let refused = relay.expect_far(SESSION, Side::A, FarAddress::new(far), at_ms(50));
    assert_eq!(refused, Err(ExpectFarError::OwnAddress(far)));
    assert_eq!(relay.query(SESSION).unwrap().side(Side::A).unwrap().stated, None);
}

#[test]
fn a_far_address_on_another_ip_with_a_port_inside_the_relays_range_is_accepted() {
    let (mut relay, a, b) = call();
    let far = addr("198.51.100.20:30002");
    let change = relay.expect_far(SESSION, Side::B, FarAddress::new(far), at_ms(50));
    assert_eq!(change, Ok(FarChange::Changed));
    let alice = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(100));
    assert_eq!(alice, Verdict::Forward { from: b.rtp, to: far });
}

#[test]
fn an_address_of_no_single_host_is_refused_by_its_name() {
    let (mut relay, a, b) = call();
    for text in ["0.0.0.0:5004", "[::ffff:0.0.0.0]:5004", "224.0.0.1:5004", "255.255.255.255:5004"]
    {
        let nobody = addr(text);
        let refused = relay.expect_far(SESSION, Side::B, FarAddress::new(nobody), at_ms(50));
        assert_eq!(refused, Err(ExpectFarError::NotOneHost(nobody)));
    }
    assert_bob_still_hears_alice(&mut relay, a.rtp, b.rtp);
}

#[test]
fn a_far_rtp_port_0_is_refused() {
    let (mut relay, a, b) = call();
    let disabled = addr("198.51.100.20:0");
    let refused = relay.expect_far(SESSION, Side::B, FarAddress::new(disabled), at_ms(50));
    assert_eq!(refused, Err(ExpectFarError::PortZero(disabled)));
    assert_bob_still_hears_alice(&mut relay, a.rtp, b.rtp);
}

#[test]
fn an_explicit_rtcp_port_0_is_refused() {
    let (mut relay, a, b) = call();
    let disabled = addr("198.51.100.20:0");
    let far = FarAddress { rtcp: Some(disabled), ..FarAddress::new(addr(BOB_STATED)) };
    assert_eq!(
        relay.expect_far(SESSION, Side::B, far, at_ms(50)),
        Err(ExpectFarError::PortZero(disabled))
    );
    let rtcp = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(100));
    assert_eq!(rtcp, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
}
