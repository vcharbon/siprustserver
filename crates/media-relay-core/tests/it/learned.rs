//! A side whose far address is stated [`Source::Learned`] holds the source
//! that sends to it, each component apart, and sends the other side's media
//! there; past [`LEARNING_WINDOW`] it hears the source it holds and no
//! other. A statement that changes the side's RTP address, its RTCP address
//! or its source learns anew; one that changes only its direction keeps
//! what the side holds. The window's own cases are `learning_window`'s.

use media_relay_core::{
    Direction, DropReason, FarAddress, FarChange, Learned, Side, Source, LEARNING_WINDOW,
};

use crate::relay::{Relay, Verdict};
use crate::support::{
    addr, at_ms, relay, state, ALICE, ALICE_RTCP, BOB_STATED, BOB_STATED_RTCP, MALLORY, RTCP_LEN,
    RTP_LEN, SESSION,
};

/// Where bob's address translator sends his RTP from.
const BOB_SOURCE: &str = "198.51.100.77:40000";
/// Where it sends his RTCP from: another mapping.
const BOB_SOURCE_RTCP: &str = "198.51.100.77:40007";
/// Bob's second stated address, after a re-offer.
const BOB_MOVED: &str = "198.51.100.21:6004";
/// Where his translator sends from after he moved.
const BOB_MOVED_SOURCE: &str = "198.51.100.78:41000";
/// Bob's RTCP address stated apart from his RTP port (RFC 3605).
const BOB_MOVED_RTCP: &str = "198.51.100.20:5011";

/// A relay with both sides of the session allocated at 0, alice stated at
/// her address, bob at his stated address with his source learned.
fn learned_call() -> (Relay, media_relay_core::PortPair, media_relay_core::PortPair) {
    let mut relay = relay(4);
    let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
    let b = relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
    state(&mut relay, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
    let bob = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
    state(&mut relay, Side::B, bob, at_ms(0)).unwrap();
    (relay, a, b)
}

fn learned(relay: &Relay) -> Learned {
    relay.query(SESSION).unwrap().side(Side::B).unwrap().learned
}

#[test]
fn before_its_party_sends_a_learned_side_receives_at_the_stated_address() {
    let (mut relay, a, b) = learned_call();
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(20));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    assert_eq!(learned(&relay), Learned::default());
}

#[test]
fn a_learned_side_takes_its_first_source_and_sends_the_other_side_there() {
    let (mut relay, a, b) = learned_call();
    let from_bob = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    assert_eq!(from_bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });
    assert_eq!(learned(&relay), Learned { rtp: Some(addr(BOB_SOURCE)), rtcp: None });
}

#[test]
fn a_third_source_is_forwarded_inside_the_window_and_refused_past_it() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let inside = relay.on_datagram(b.rtp, addr(MALLORY), RTP_LEN, at_ms(500));
    assert_eq!(inside, Verdict::Forward { from: a.rtp, to: addr(ALICE) }, "inside the window");
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(520));
    let after = LEARNING_WINDOW + at_ms(1);
    let past = relay.on_datagram(b.rtp, addr(MALLORY), RTP_LEN, after);
    assert_eq!(past, Verdict::Drop(DropReason::StrictSource), "past the window");
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, after);
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });
    let side_b = relay.query(SESSION).unwrap().side(Side::B).unwrap().counters;
    assert_eq!((side_b.received.packets, side_b.dropped_strict_source), (3, 1));
}

#[test]
fn inside_the_window_the_stated_address_takes_the_place_of_the_source_taken() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(MALLORY), RTP_LEN, at_ms(20));
    let stated = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(400));
    assert_eq!(stated, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    let stale = relay.on_datagram(b.rtp, addr(MALLORY), RTP_LEN, at_ms(420));
    assert_eq!(stale, Verdict::Drop(DropReason::StrictSource));
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(440));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
}

#[test]
fn past_the_window_the_stated_address_is_a_foreign_source_too() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let after = at_ms(20) + LEARNING_WINDOW;
    let stated = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, after);
    assert_eq!(stated, Verdict::Drop(DropReason::StrictSource));
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, after);
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });
}

#[test]
fn rtcp_is_learned_apart_from_rtp() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let rtcp_to_bob = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(30));
    assert_eq!(rtcp_to_bob, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
    let rtcp_from_bob = relay.on_datagram(b.rtcp, addr(BOB_SOURCE_RTCP), RTCP_LEN, at_ms(40));
    assert_eq!(rtcp_from_bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) });
    let rtcp_to_bob = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(50));
    assert_eq!(rtcp_to_bob, Verdict::Forward { from: b.rtcp, to: addr(BOB_SOURCE_RTCP) });
    let expected = Learned { rtp: Some(addr(BOB_SOURCE)), rtcp: Some(addr(BOB_SOURCE_RTCP)) };
    assert_eq!(learned(&relay), expected);
}

#[test]
fn a_source_is_taken_from_a_datagram_its_direction_withholds() {
    let (mut relay, a, b) = learned_call();
    let closed = FarAddress::new(addr(ALICE)).with_direction(media_relay_core::Direction::SendOnly);
    state(&mut relay, Side::A, closed, at_ms(0)).unwrap();
    let from_bob = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    assert_eq!(from_bob, Verdict::Drop(DropReason::Withheld), "alice receives nothing");
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });
}

#[test]
fn a_new_statement_learns_anew() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let moved = FarAddress::new(addr(BOB_MOVED)).with_source(Source::Learned);
    state(&mut relay, Side::B, moved, at_ms(30)).unwrap();
    assert_eq!(learned(&relay), Learned::default(), "the statement forgets the source");
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(60_000));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_MOVED) });
    let from_new = relay.on_datagram(b.rtp, addr(BOB_MOVED_SOURCE), RTP_LEN, at_ms(60_020));
    assert_eq!(from_new, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
    let from_old = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(60_040));
    assert_eq!(from_old, Verdict::Drop(DropReason::StrictSource));
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(60_060));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_MOVED_SOURCE) });
}

/// A relay of [`learned_call`] whose bob took his RTP and RTCP sources at
/// 20 and 30 ms.
fn learned_call_with_sources_taken(
) -> (Relay, media_relay_core::PortPair, media_relay_core::PortPair) {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    relay.on_datagram(b.rtcp, addr(BOB_SOURCE_RTCP), RTCP_LEN, at_ms(30));
    let taken = Learned { rtp: Some(addr(BOB_SOURCE)), rtcp: Some(addr(BOB_SOURCE_RTCP)) };
    assert_eq!(learned(&relay), taken);
    (relay, a, b)
}

#[test]
fn a_statement_that_changes_only_the_rtp_address_forgets_every_source_taken() {
    let (mut relay, a, b) = learned_call_with_sources_taken();
    let bob = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
    let moved = FarAddress { rtp: addr(BOB_MOVED), ..bob };
    assert_eq!(state(&mut relay, Side::B, moved, at_ms(35)).unwrap(), FarChange::Changed);
    assert_eq!(learned(&relay), Learned::default());
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_MOVED) });
    let rtcp_to_bob = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(50));
    assert_eq!(rtcp_to_bob, Verdict::Forward { from: b.rtcp, to: addr(BOB_STATED_RTCP) });
}

#[test]
fn a_statement_that_changes_only_the_rtcp_address_forgets_every_source_taken() {
    let (mut relay, a, b) = learned_call_with_sources_taken();
    let bob = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
    let moved = FarAddress { rtcp: Some(addr(BOB_MOVED_RTCP)), ..bob };
    assert_eq!(state(&mut relay, Side::B, moved, at_ms(35)).unwrap(), FarChange::Changed);
    assert_eq!(learned(&relay), Learned::default());
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    let rtcp_to_bob = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(50));
    assert_eq!(rtcp_to_bob, Verdict::Forward { from: b.rtcp, to: addr(BOB_MOVED_RTCP) });
}

/// A side whose source is stated, stated again learned at the same
/// address, takes the first source that sends; a side that took a source,
/// stated stated and then learned again at the same address, takes the
/// first source after that, not the one it took before.
#[test]
fn a_statement_that_changes_only_the_source_to_learned_takes_the_first_source() {
    let (mut relay, a, b) = crate::support::call();
    let refused = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    assert_eq!(refused, Verdict::Drop(DropReason::StrictSource), "stated");
    let bob = FarAddress::new(addr(BOB_STATED));
    let learning = bob.with_source(Source::Learned);
    assert_eq!(state(&mut relay, Side::B, learning, at_ms(30)).unwrap(), FarChange::Changed);
    let taken = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(40));
    assert_eq!(taken, Verdict::Forward { from: a.rtp, to: addr(ALICE) }, "learned");
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(60));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });

    state(&mut relay, Side::B, bob, at_ms(70)).unwrap();
    state(&mut relay, Side::B, learning, at_ms(70)).unwrap();
    let moved = relay.on_datagram(b.rtp, addr(BOB_MOVED_SOURCE), RTP_LEN, at_ms(80));
    assert_eq!(moved, Verdict::Forward { from: a.rtp, to: addr(ALICE) }, "learned anew");
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(100));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_MOVED_SOURCE) });
    assert_eq!(learned(&relay).rtp, Some(addr(BOB_MOVED_SOURCE)));
}

#[test]
fn a_statement_that_changes_nothing_keeps_the_source_taken() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let same = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
    state(&mut relay, Side::B, same, at_ms(30)).unwrap();
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(40));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) });
}

const DIRECTIONS: [Direction; 4] =
    [Direction::SendRecv, Direction::SendOnly, Direction::RecvOnly, Direction::Inactive];

/// Bob's side stated learned flowing `from`, his RTP and RTCP sources
/// taken at 20 and 30 ms, then stated again flowing `to` at the same
/// addresses: the statement is a change, his sources are kept, alice's
/// media goes to them as `to` lets it, they are still admitted, and past
/// the window his stated address is still a foreign source.
fn restated_with_another_direction_keeps_the_sources(from: Direction, to: Direction) {
    let pair = format!("{from:?} to {to:?}");
    let (mut relay, a, b) = learned_call();
    let bob = FarAddress::new(addr(BOB_STATED)).with_source(Source::Learned);
    state(&mut relay, Side::B, bob.with_direction(from), at_ms(0)).unwrap();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    relay.on_datagram(b.rtcp, addr(BOB_SOURCE_RTCP), RTCP_LEN, at_ms(30));
    let change = state(&mut relay, Side::B, bob.with_direction(to), at_ms(35)).unwrap();
    assert_eq!(change, FarChange::Changed, "{pair}: the direction is stated anew");
    let taken = Learned { rtp: Some(addr(BOB_SOURCE)), rtcp: Some(addr(BOB_SOURCE_RTCP)) };
    assert_eq!(learned(&relay), taken, "{pair}: the sources taken are kept");

    let rtcp_to_bob = relay.on_datagram(a.rtcp, addr(ALICE_RTCP), RTCP_LEN, at_ms(40));
    assert_eq!(rtcp_to_bob, Verdict::Forward { from: b.rtcp, to: addr(BOB_SOURCE_RTCP) }, "{pair}");
    let rtp_to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(50));
    let expected = if to.receives() {
        Verdict::Forward { from: b.rtp, to: addr(BOB_SOURCE) }
    } else {
        Verdict::Drop(DropReason::Withheld)
    };
    assert_eq!(rtp_to_bob, expected, "{pair}: alice's RTP as bob's direction lets it");

    let past = at_ms(20) + LEARNING_WINDOW + at_ms(1);
    let stated = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, past);
    assert_eq!(stated, Verdict::Drop(DropReason::StrictSource), "{pair}: no window opened");
    let from_bob = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, past);
    assert_eq!(from_bob, Verdict::Forward { from: a.rtp, to: addr(ALICE) }, "{pair}");
    let rtcp_from_bob = relay.on_datagram(b.rtcp, addr(BOB_SOURCE_RTCP), RTCP_LEN, past);
    assert_eq!(rtcp_from_bob, Verdict::Forward { from: a.rtcp, to: addr(ALICE_RTCP) }, "{pair}");
}

#[test]
fn a_statement_that_changes_only_the_direction_keeps_the_sources_taken() {
    for from in DIRECTIONS {
        for to in DIRECTIONS.into_iter().filter(|to| *to != from) {
            restated_with_another_direction_keeps_the_sources(from, to);
        }
    }
}

#[test]
fn a_side_stated_again_with_its_source_stated_hears_the_stated_address_alone() {
    let (mut relay, a, b) = learned_call();
    relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(20));
    let stated = FarAddress::new(addr(BOB_STATED));
    assert_eq!(state(&mut relay, Side::B, stated, at_ms(30)).unwrap(), FarChange::Changed);
    let from_source = relay.on_datagram(b.rtp, addr(BOB_SOURCE), RTP_LEN, at_ms(40));
    assert_eq!(from_source, Verdict::Drop(DropReason::StrictSource));
    let to_bob = relay.on_datagram(a.rtp, addr(ALICE), RTP_LEN, at_ms(60));
    assert_eq!(to_bob, Verdict::Forward { from: b.rtp, to: addr(BOB_STATED) });
    assert_eq!(learned(&relay), Learned::default());
    let from_stated = relay.on_datagram(b.rtp, addr(BOB_STATED), RTP_LEN, at_ms(80));
    assert_eq!(from_stated, Verdict::Forward { from: a.rtp, to: addr(ALICE) });
}
