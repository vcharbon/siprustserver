//! A learned side's learning window: one case per behaviour measured on the
//! reference relay (the window opens at the statement, a source whose rank
//! is at least the best admitted in it is admitted and held, the source held
//! at its end is final, and after an empty window the first source to send
//! is final at once), and the cases of datagrams given after one of a later
//! instant: the window ends at the first datagram at or past its end, of
//! either component, and a datagram read before the statement that opened
//! it is refused.

use std::net::SocketAddr;

use media_relay_core::{
    Direction, DropReason, FarAddress, PortPair, Side, Source, LEARNING_WINDOW,
};

use crate::relay::{Relay, Verdict};
use crate::support::{
    addr, at_ms, relay, state, ALICE, ALICE_RTCP, BOB_OTHER_PORT, BOB_STATED, RTCP_LEN, RTP_LEN,
    SESSION,
};

/// Where bob's address translator sends from: neither the IP nor the port
/// of his stated address.
const BOB_SOURCE: &str = "198.51.100.77:40000";
/// Where bob's translator sends his RTCP from.
const BOB_SOURCE_RTCP: &str = "198.51.100.77:40001";
/// A second source of no rank.
const OTHER_SOURCE: &str = "198.51.100.79:40100";
/// Another IP on the port of bob's stated address.
const BOB_SAME_PORT: &str = "198.51.100.99:5004";
/// Bob's stated address once the answering dialog states its own.
const BOB_ANSWERED: &str = "198.51.100.21:6004";
/// Where the answering party's translator sends from.
const ANSWERING_SOURCE: &str = "198.51.100.78:41000";

/// The instant, in ms, at which the window opened at `opened` ms ends.
fn end_of_window_from(opened: u64) -> u64 {
    opened + u64::try_from(LEARNING_WINDOW.as_millis()).unwrap()
}

/// A call whose alice is stated at her address and whose bob is stated at
/// [`BOB_STATED`] with his source learned, both at 0.
struct Call {
    relay: Relay,
    a: PortPair,
    b: PortPair,
}

impl Call {
    fn new() -> Self {
        let mut relay = relay(4);
        let a = relay.allocate(SESSION, Side::A, at_ms(0)).unwrap();
        let b = relay.allocate(SESSION, Side::B, at_ms(0)).unwrap();
        state(&mut relay, Side::A, FarAddress::new(addr(ALICE)), at_ms(0)).unwrap();
        let mut call = Self { relay, a, b };
        call.bob_stated_at(BOB_STATED, 0);
        call
    }

    /// Bob stated at `address`, his source learned, at `ms`.
    fn bob_stated_at(&mut self, address: &str, ms: u64) {
        let bob = FarAddress::new(addr(address)).with_source(Source::Learned);
        state(&mut self.relay, Side::B, bob, at_ms(ms)).unwrap();
    }

    fn sends(&mut self, src: &str, ms: u64) -> Verdict {
        self.relay.on_datagram(self.b.rtp, addr(src), RTP_LEN, at_ms(ms))
    }

    /// Bob's port forwards to alice an RTP datagram from `src` at `ms`.
    fn admits(&mut self, src: &str, ms: u64) {
        let forwarded = Verdict::Forward { from: self.a.rtp, to: addr(ALICE) };
        assert_eq!(self.sends(src, ms), forwarded, "{src} at {ms} ms is admitted");
    }

    /// Bob's port refuses an RTP datagram from `src` at `ms`.
    fn refuses(&mut self, src: &str, ms: u64) {
        let refused = Verdict::Drop(DropReason::StrictSource);
        assert_eq!(self.sends(src, ms), refused, "{src} at {ms} ms is refused");
    }

    /// Alice's RTP datagram at `ms` goes to `to`.
    fn alice_reaches(&mut self, to: &str, ms: u64) {
        let verdict = self.relay.on_datagram(self.a.rtp, addr(ALICE), RTP_LEN, at_ms(ms));
        assert_eq!(
            verdict,
            Verdict::Forward { from: self.b.rtp, to: addr(to) },
            "alice at {ms} ms"
        );
    }

    /// The RTP source the relay reports bob's side holds.
    fn held(&self) -> Option<SocketAddr> {
        self.relay.query(SESSION).unwrap().side(Side::B).unwrap().learned.rtp
    }
}

#[test]
fn a_second_source_inside_the_window_is_forwarded_and_held_when_it_sends_last() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    call.alice_reaches(BOB_SOURCE, 210);
    call.admits(OTHER_SOURCE, 1200);
    call.alice_reaches(OTHER_SOURCE, 1210);
    call.admits(BOB_SOURCE, 1220);
    call.alice_reaches(BOB_SOURCE, 1230);
    call.admits(OTHER_SOURCE, 1240);
    call.alice_reaches(OTHER_SOURCE, 1250);
    let end = end_of_window_from(0);
    call.refuses(BOB_SOURCE, end);
    call.admits(OTHER_SOURCE, end + 20);
    call.alice_reaches(OTHER_SOURCE, end + 30);
    assert_eq!(call.held(), Some(addr(OTHER_SOURCE)));
}

#[test]
fn a_second_source_past_the_window_is_refused() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    let end = end_of_window_from(0);
    call.refuses(OTHER_SOURCE, end);
    call.refuses(OTHER_SOURCE, end + 1200);
    call.alice_reaches(BOB_SOURCE, end + 1210);
    assert_eq!(call.held(), Some(addr(BOB_SOURCE)));
}

/// The window opens at the statement, not at the first datagram, and its
/// end is past it: a source admitted at its last millisecond is final at it.
#[test]
fn the_window_runs_from_the_statement_to_its_end_excluded() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    let end = end_of_window_from(0);
    call.admits(OTHER_SOURCE, end - 1);
    call.refuses(BOB_SOURCE, end);
    call.alice_reaches(OTHER_SOURCE, end + 10);
    assert_eq!(call.held(), Some(addr(OTHER_SOURCE)));
}

/// A call whose bob, stated at 0, is held at his translator's source from
/// 200 ms.
fn held_at_his_source_from_200_ms() -> Call {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    call.alice_reaches(BOB_SOURCE, 210);
    call
}

/// The window is 3 s from the statement at 0: a second source sending first
/// at 2 999 ms is admitted and final, at 3 000 ms refused.
#[test]
fn a_second_source_is_admitted_at_2999_ms_from_the_statement_and_refused_at_3000_ms() {
    let mut call = held_at_his_source_from_200_ms();
    call.admits(OTHER_SOURCE, 2_999);
    call.refuses(BOB_SOURCE, 3_000);
    call.admits(OTHER_SOURCE, 4_200);
    call.alice_reaches(OTHER_SOURCE, 4_210);

    let mut call = held_at_his_source_from_200_ms();
    call.refuses(OTHER_SOURCE, 3_000);
    call.refuses(OTHER_SOURCE, 4_200);
    call.alice_reaches(BOB_SOURCE, 4_210);
    assert_eq!(call.held(), Some(addr(BOB_SOURCE)));
}

/// A statement of the direction alone at 1 000 ms keeps the window opened
/// at 0 and the source held: a datagram read at 900 ms and given after it
/// is admitted, a new source is admitted at 1 200 ms, and the window still
/// ends at 3 000 ms.
#[test]
fn a_statement_that_keeps_the_addresses_and_the_source_keeps_the_window_where_it_ends() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    let on_hold = FarAddress::new(addr(BOB_STATED))
        .with_source(Source::Learned)
        .with_direction(Direction::RecvOnly);
    state(&mut call.relay, Side::B, on_hold, at_ms(1_000)).unwrap();
    call.alice_reaches(BOB_SOURCE, 1_010);
    call.admits(BOB_SOURCE, 900);
    call.admits(OTHER_SOURCE, 1_200);
    call.alice_reaches(OTHER_SOURCE, 1_210);
    call.admits(OTHER_SOURCE, 2_999);
    call.refuses(BOB_SOURCE, 3_000);
    call.admits(OTHER_SOURCE, 3_100);
    call.refuses(BOB_SOURCE, 3_900);
    call.alice_reaches(OTHER_SOURCE, 3_910);
    assert_eq!(call.held(), Some(addr(OTHER_SOURCE)));
}

/// A datagram at the window's end ends it: one read earlier but given after
/// it finds the source held final.
#[test]
fn a_datagram_of_an_older_instant_given_after_the_windows_end_finds_it_ended() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    let end = end_of_window_from(0);
    call.admits(BOB_SOURCE, end);
    call.refuses(OTHER_SOURCE, end - 1);
    call.alice_reaches(BOB_SOURCE, end + 10);
    assert_eq!(call.held(), Some(addr(BOB_SOURCE)));
}

/// A datagram read before a statement that opens the window and given after
/// it belongs to the source heard before: the side takes nothing of it. Its
/// party receives at the new stated address until a source sends, and the
/// first source after the empty window is held and final at once.
#[test]
fn a_datagram_read_before_the_statement_that_opened_the_window_is_refused() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    call.bob_stated_at(BOB_ANSWERED, 10_000);
    let read_before = call.sends(BOB_SOURCE, 9_990);
    call.alice_reaches(BOB_ANSWERED, 11_000);
    call.admits(ANSWERING_SOURCE, 13_500);
    call.alice_reaches(ANSWERING_SOURCE, 13_520);
    call.refuses(BOB_SOURCE, 13_540);
    assert_eq!(call.held(), Some(addr(ANSWERING_SOURCE)));
    assert_eq!(read_before, Verdict::Drop(DropReason::StrictSource), "read at 9 990 ms");
}

/// The window is one for the side's RTP and RTCP: an RTCP datagram at its
/// end ends it, and an RTP datagram read before that and given after it
/// finds the RTP source held final.
#[test]
fn an_rtcp_datagram_at_the_windows_end_ends_it_for_rtp_too() {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    let rtcp = call.relay.on_datagram(call.b.rtcp, addr(BOB_SOURCE_RTCP), RTCP_LEN, at_ms(3_000));
    assert_eq!(rtcp, Verdict::Forward { from: call.a.rtcp, to: addr(ALICE_RTCP) });
    call.refuses(OTHER_SOURCE, 2_999);
    call.alice_reaches(BOB_SOURCE, 3_010);
    assert_eq!(call.held(), Some(addr(BOB_SOURCE)));
}

/// A party silent through the window receives at its stated address; the
/// first source after the window is final at once, even against a datagram
/// from the stated address itself.
#[test]
fn after_an_empty_window_the_first_source_to_send_is_final_at_once() {
    let mut call = Call::new();
    call.alice_reaches(BOB_STATED, 14_000);
    assert_eq!(call.held(), None);
    call.admits(BOB_SOURCE, 15_000);
    call.alice_reaches(BOB_SOURCE, 15_010);
    call.refuses(BOB_STATED, 15_020);
    call.refuses(OTHER_SOURCE, 15_040);
    call.alice_reaches(BOB_SOURCE, 15_050);
    assert_eq!(call.held(), Some(addr(BOB_SOURCE)));
}

/// A source of rank `ranked` joining a source of no rank inside the window.
fn a_ranked_source_is_held_at_its_first_datagram(ranked: &str) {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    call.alice_reaches(BOB_SOURCE, 210);
    call.admits(ranked, 600);
    call.alice_reaches(ranked, 610);
    call.refuses(BOB_SOURCE, 620);
    call.admits(ranked, 640);
    call.refuses(BOB_SOURCE, 660);
    call.alice_reaches(ranked, 670);
    let end = end_of_window_from(0);
    call.refuses(BOB_SOURCE, end + 20);
    call.admits(ranked, end + 40);
    assert_eq!(call.held(), Some(addr(ranked)), "{ranked}");
}

#[test]
fn a_ranked_source_is_held_at_its_first_datagram_and_a_source_of_no_rank_refused_after_it() {
    for ranked in [BOB_STATED, BOB_OTHER_PORT, BOB_SAME_PORT] {
        a_ranked_source_is_held_at_its_first_datagram(ranked);
    }
}

#[test]
fn a_higher_rank_takes_the_place_of_a_lower_one_and_a_lower_one_is_refused_after_it() {
    let mut call = Call::new();
    call.admits(BOB_SAME_PORT, 200);
    call.admits(BOB_OTHER_PORT, 400);
    call.refuses(BOB_SAME_PORT, 420);
    call.alice_reaches(BOB_OTHER_PORT, 430);
    call.admits(BOB_STATED, 600);
    call.refuses(BOB_OTHER_PORT, 620);
    call.refuses(BOB_SAME_PORT, 640);
    call.alice_reaches(BOB_STATED, 650);
    assert_eq!(call.held(), Some(addr(BOB_STATED)));
}

/// Bob's source taken from his first early dialog, then the answering
/// dialog's statement at 10 s: the stale source sends once more right after
/// it, the answering party 20 ms later, then both every 20 ms.
fn answered_while_the_stale_source_sends() -> Call {
    let mut call = Call::new();
    call.admits(BOB_SOURCE, 200);
    call.admits(BOB_SOURCE, 9_980);
    call.bob_stated_at(BOB_ANSWERED, 10_000);
    call.alice_reaches(BOB_ANSWERED, 10_000);
    call
}

#[test]
fn a_stale_source_that_stops_inside_the_window_leaves_the_answering_party_held() {
    let mut call = answered_while_the_stale_source_sends();
    for tick in 0..25 {
        call.admits(BOB_SOURCE, 10_001 + 20 * tick);
        call.admits(ANSWERING_SOURCE, 10_021 + 20 * tick);
    }
    let end = end_of_window_from(10_000);
    for ms in (10_521..end).step_by(20) {
        call.admits(ANSWERING_SOURCE, ms);
    }
    call.alice_reaches(ANSWERING_SOURCE, 10_600);
    call.refuses(BOB_SOURCE, end);
    call.admits(ANSWERING_SOURCE, end + 1);
    call.refuses(BOB_SOURCE, end + 2_000);
    call.alice_reaches(ANSWERING_SOURCE, end + 2_010);
    assert_eq!(call.held(), Some(addr(ANSWERING_SOURCE)));
}

/// The stale source and the answering party both send past the window, the
/// one of `last` 10 ms after the other each time: the one that sent last
/// before the window's end is held, and the other is refused from then on.
fn both_send_past_the_window(last: &str) {
    let first = if last == BOB_SOURCE { ANSWERING_SOURCE } else { BOB_SOURCE };
    let mut call = answered_while_the_stale_source_sends();
    let end = end_of_window_from(10_000);
    for ms in (10_001..end - 10).step_by(20) {
        call.admits(first, ms);
        call.admits(last, ms + 10);
    }
    call.refuses(first, end + 1);
    call.admits(last, end + 11);
    call.alice_reaches(last, end + 20);
    assert_eq!(call.held(), Some(addr(last)), "{last} sent last");
}

#[test]
fn a_stale_source_sending_past_the_window_leaves_the_one_that_sent_last_before_its_end_held() {
    both_send_past_the_window(ANSWERING_SOURCE);
    both_send_past_the_window(BOB_SOURCE);
}
