//! The rules against the signalling: rule 8 (only between the addresses
//! one session's two parties stated), rule 9 (no RTP on a direction a hold
//! closed; RTCP exempt), rule 10 (none before a description, none after the
//! session ended past the grace), rule 5 (a payload type the taker's
//! description lists). The ordinary paths of a call trip none of them:
//! early media before the answer, the packets sent before a BYE reached
//! their sender, a hold and its resume.

use rtp_rules::{
    check, Description, Direction, Ending, Exchange, Instants, Kind, Level, Opening, Options,
    Outcome, Purpose, Session, Signalling, Tolerance,
};
use rtp_trace::MediaTrace;
use rtp_wire::PayloadType;

use crate::records::{addr, formats, hand, kinds, only, records, Rtp, Sent, ALICE, BOB};

const ALICE_END: &str = "alice-tag";
const BOB_END: &str = "bob-tag";
const MALLORY: &str = "192.0.2.66:40000";
const CAROL: &str = "192.0.2.30:49170";

/// A description by `party` of a PCMU stream received at `rtp`, sent at
/// `sent_ms` and delivered a hop of 100 ms later.
fn described(party: &str, rtp: &str, sent_ms: u64, direction: Direction) -> Description {
    let rtp = addr(rtp);
    Description {
        party: party.to_string(),
        sent_ms,
        delivered_ms: Some(sent_ms + 100),
        rtp: Some(rtp),
        rtcp: Some(std::net::SocketAddr::new(rtp.ip(), rtp.port() + 1)),
        direction,
        payload_types: vec![PayloadType::new(0).unwrap(), PayloadType::new(101).unwrap()],
    }
}

/// `offer`, answered by `answer`.
fn answered(offer: Description, answer: Description) -> Exchange {
    Exchange::offered(offer, Outcome::Answered(answer))
}

/// Alice's offer at 0 and bob's answer at 200, then `more`; alice's BYE
/// reaches bob at `ended_ms`, a hop after she sent it, when given.
fn call(ended_ms: Option<u64>, more: Vec<Exchange>) -> Signalling {
    let mut exchanges = vec![answered(
        described(ALICE_END, ALICE, 0, Direction::SendRecv),
        described(BOB_END, BOB, 200, Direction::SendRecv),
    )];
    exchanges.extend(more);
    let ended = ended_ms.map(|at| Ending {
        by: ALICE_END.to_string(),
        at: Instants { sent_ms: at - 100, delivered_ms: Some(at) },
    });
    Signalling { sessions: vec![Session { exchanges, ended, opening_unseen: false }] }
}

/// A talkspurt of `n` PCMU packets of `ssrc` from `from` to `to`, a packet
/// every 20 ms from `start_ms`, numbered from `1000 + first`; each
/// timestamp follows the send instant and the first carries the marker.
fn spurt(from: &str, to: &str, ssrc: u32, first: u16, n: u16, start_ms: u64) -> Vec<Sent> {
    (0..n)
        .map(|i| {
            let at_ms = start_ms + 20 * u64::from(i);
            let fields = Rtp {
                ssrc,
                seq: 1000 + first + i,
                timestamp: 8000 + 8 * u32::try_from(at_ms).unwrap(),
                payload_type: 0,
                marker: i == 0,
            };
            hand(at_ms, from, to, fields, 0xd5)
        })
        .collect()
}

fn checked(sent: Vec<Sent>, signalling: Signalling) -> rtp_rules::Report {
    let options = Options {
        formats: formats(),
        signalling: Some(signalling),
        tolerance: Tolerance::EXACT,
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(sent)), options)
}

#[test]
fn an_answered_call_both_ways_trips_no_rule() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 50, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 50, 300));
    assert_eq!(kinds(&checked(sent, call(Some(1500), vec![]))), []);
}

/// A trace that misses the call's opening shows bob's answer to a re-offer
/// at 1 000 ms: alice's media to an address no description states is not
/// judged against the signalling before it, and is after it; with the
/// re-offer unanswered, none of it is.
#[test]
fn media_before_what_the_trace_shows_of_a_session_whose_opening_it_misses_is_not_judged() {
    let offer = described(ALICE_END, ALICE, 900, Direction::SendRecv);
    let reoffer = answered(offer.clone(), described(BOB_END, BOB, 1000, Direction::SendRecv));
    let session = Session { exchanges: vec![reoffer], ended: None, opening_unseen: true };
    let mut sent = spurt(ALICE, MALLORY, 0xa, 0, 20, 500);
    sent.extend(spurt(ALICE, MALLORY, 0xa, 20, 5, 1200));
    let report = checked(sent, Signalling { sessions: vec![session] });
    let finding = only(&report);
    assert_eq!((finding.kind, finding.count, finding.at_ms), (Kind::AddressUnstated, 5, 1200));

    let pending = Exchange::offered(offer, Outcome::Pending);
    let unanswered = Session { exchanges: vec![pending], ended: None, opening_unseen: true };
    let sent = spurt(ALICE, MALLORY, 0xa, 0, 50, 500);
    let unjudged = Signalling { sessions: vec![unanswered.clone()] };
    assert_eq!(kinds(&checked(sent.clone(), unjudged)), []);

    let mut beside_a_seen_one = call(None, vec![]);
    beside_a_seen_one.sessions.push(unanswered);
    let report = checked(sent, beside_a_seen_one);
    assert_eq!(kinds(&report), [(Kind::AddressUnstated, 50)], "alice's address is also seen");
}

/// Bob's 183 answers at 100; he sends before his 200.
#[test]
fn early_media_after_a_provisional_answer_trips_no_rule() {
    let early = answered(
        described(ALICE_END, ALICE, 0, Direction::SendRecv),
        described(BOB_END, BOB, 100, Direction::SendRecv),
    );
    let signalling = Signalling {
        sessions: vec![Session { exchanges: vec![early], ended: None, opening_unseen: false }],
    };
    let sent = spurt(BOB, ALICE, 0xb, 0, 10, 150);
    assert_eq!(kinds(&checked(sent, signalling)), []);
}

/// Carol answers alice's offer too, at 300, in a dialog alice does not
/// follow: carol's media under her own answer trips nothing, nor does
/// alice's toward bob, whose answer alice still holds; alice's toward
/// carol is between two ends no exchange held for alice pairs.
#[test]
fn an_answer_its_offerer_does_not_follow_holds_its_answerer_alone() {
    let unfollowed = Exchange {
        opening: Opening::Unfollowed,
        ..answered(
            described(ALICE_END, ALICE, 0, Direction::SendRecv),
            described("carol-tag", CAROL, 300, Direction::SendRecv),
        )
    };
    let sent = [
        spurt(CAROL, ALICE, 0xc, 0, 5, 500),
        spurt(ALICE, BOB, 0xa, 0, 5, 500),
        spurt(ALICE, CAROL, 0xd, 0, 5, 500),
    ]
    .concat();
    let report = checked(sent, call(None, vec![unfollowed]));
    let failing: Vec<(Kind, std::net::SocketAddr)> =
        report.failing().map(|f| (f.kind, f.charged())).collect();
    assert_eq!(failing, [(Kind::AddressUnpaired, addr(ALICE))], "{:#?}", report.findings());
}

/// Bob answered at 200; carol's answer at 300 stands aside, and her dialog
/// ends by her own final at 1000 (her answer to the CANCEL alice's side
/// sent her). Her media under her own answer before it trips nothing; from
/// 1020 it is after her dialog ended, while the session goes on for alice
/// and bob.
#[test]
fn an_answer_its_offerer_does_not_follow_ends_with_its_dialog() {
    let left = Ending {
        by: "carol-tag".to_string(),
        at: Instants { sent_ms: 1000, delivered_ms: Some(1100) },
    };
    let unfollowed = Exchange {
        opening: Opening::Unfollowed,
        dialog_ended: Some(left),
        ..answered(
            described(ALICE_END, ALICE, 0, Direction::SendRecv),
            described("carol-tag", CAROL, 300, Direction::SendRecv),
        )
    };
    let sent = [
        spurt(CAROL, ALICE, 0xc, 0, 5, 500),
        spurt(CAROL, ALICE, 0xc, 5, 3, 1020),
        spurt(ALICE, BOB, 0xa, 0, 10, 900),
    ]
    .concat();
    let report = checked(sent, call(None, vec![unfollowed]));
    let after = only(&report);
    assert_eq!((after.kind, after.count, after.charged()), (Kind::AfterEnd, 3, addr(CAROL)));
    assert_eq!(after.fact, "sent 20 ms after its dialog ended");
}

/// Alice's BYE leaves at 1000 and reaches bob at 1100: bob sends until
/// then, and nothing after.
#[test]
fn packets_sent_before_the_bye_reached_their_sender_trip_no_rule() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 35, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 40, 300));
    assert!(sent.iter().all(|s| s.at_ms <= 1100));
    assert_eq!(kinds(&checked(sent, call(Some(1100), vec![]))), []);
}

#[test]
fn a_packet_after_the_session_ended_fails_a_test() {
    let sent = spurt(BOB, ALICE, 0xb, 0, 45, 300);
    let report = checked(sent, call(Some(1100), vec![]));
    let after = only(&report);
    assert_eq!((after.kind, after.level, after.count), (Kind::AfterEnd, Level::Gate, 4));
    assert_eq!(after.fact, "sent 20 ms after the session ended");
}

#[test]
fn a_packet_within_the_grace_after_the_end_trips_no_rule() {
    let sent = spurt(BOB, ALICE, 0xb, 0, 45, 300);
    let options = Options {
        formats: formats(),
        signalling: Some(call(Some(1100), vec![])),
        tolerance: Tolerance { grace_ms: 80, ..Tolerance::EXACT },
        ..Options::assert_exact()
    };
    assert_eq!(kinds(&check(&MediaTrace::new(records(sent)), options)), []);
}

#[test]
fn media_before_its_senders_description_fails_a_test() {
    let sent = spurt(BOB, ALICE, 0xb, 0, 10, 100);
    let report = checked(sent, call(None, vec![]));
    let before = only(&report);
    assert_eq!((before.kind, before.count), (Kind::BeforeDescription, 5));
    assert_eq!(
        before.fact,
        "sent at 100 ms, before the exchange that holds for its sender from 200 ms"
    );
}

/// A test that measures its quality counts media before its sender's
/// description in the measure: a note here, the same finding and count.
#[test]
fn media_before_its_senders_description_is_a_note_where_the_test_measures() {
    let sent = spurt(BOB, ALICE, 0xb, 0, 10, 100);
    let options = Options {
        purpose: Purpose::Measure,
        formats: formats(),
        signalling: Some(call(None, vec![])),
        ..Options::assert_exact()
    };
    let report = check(&MediaTrace::new(records(sent)), options);
    let before = only(&report);
    assert_eq!(
        (before.kind, before.level, before.count),
        (Kind::BeforeDescription, Level::Advisory, 5)
    );
    assert_eq!(report.failing().count(), 0);
}

#[test]
fn a_source_no_description_states_fails_a_test_and_is_charged_to_it() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 5, 300);
    sent.extend(spurt(MALLORY, BOB, 0xc, 0, 5, 300));
    let report = checked(sent, call(None, vec![]));
    let unstated = only(&report);
    assert_eq!((unstated.kind, unstated.level), (Kind::AddressUnstated, Level::Gate));
    assert_eq!(unstated.from, addr(MALLORY));
    assert_eq!(unstated.fact, "from 192.0.2.66:40000, which no description states");
}

/// Carol is a party of another session: alice's media to her is between
/// two stated addresses that no one session pairs.
#[test]
fn media_between_two_sessions_fails_a_test() {
    let mut signalling = call(None, vec![]);
    signalling.sessions.push(Session {
        exchanges: vec![answered(
            described("carol-tag", CAROL, 0, Direction::SendRecv),
            described("dave-tag", "203.0.113.9:40000", 200, Direction::SendRecv),
        )],
        ended: None,
        opening_unseen: false,
    });
    let report = checked(spurt(ALICE, CAROL, 0xa, 0, 5, 300), signalling);
    assert_eq!(only(&report).kind, Kind::AddressUnpaired);
}

/// Alice calls bob again from the addresses of a call whose BYE reached bob
/// at 1100: her offer at 2000, bob's answer at 2200, a new source each way.
/// Each packet of the second call is the second session's, which holds for
/// it; the ended one does not claim it. The new source on each path is a
/// note (RFC 3550 §8).
#[test]
fn a_later_call_from_the_addresses_an_ended_one_stated_trips_no_rule() {
    let mut signalling = call(Some(1100), vec![]);
    signalling.sessions.push(Session {
        exchanges: vec![answered(
            described("alice-tag-2", ALICE, 2000, Direction::SendRecv),
            described("bob-tag-2", BOB, 2200, Direction::SendRecv),
        )],
        ended: None,
        opening_unseen: false,
    });
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 35, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 40, 300));
    sent.extend(spurt(ALICE, BOB, 0xc, 0, 50, 2300));
    sent.extend(spurt(BOB, ALICE, 0xd, 0, 50, 2300));
    let new_source = (Kind::SsrcChange, 1);
    assert_eq!(kinds(&checked(sent, signalling)), [new_source, new_source]);
}

/// Bob moves to another port by his answer to a re-offer at 600, and the
/// call ends for him at 1100; he is called again at his first port, the
/// second call ending for him at 3100. His packets past 3100 come from an
/// address the first session no longer holds for him at their send: they
/// are the second session's, each sent after it ended.
#[test]
fn a_packet_after_two_sessions_ended_is_charged_to_the_one_that_holds_its_addresses() {
    let moved = answered(
        described(ALICE_END, ALICE, 500, Direction::SendRecv),
        described(BOB_END, "198.51.100.20:5006", 600, Direction::SendRecv),
    );
    let mut signalling = call(Some(1100), vec![moved]);
    signalling.sessions.push(Session {
        exchanges: vec![answered(
            described("alice-tag-2", ALICE, 2000, Direction::SendRecv),
            described("bob-tag-2", BOB, 2200, Direction::SendRecv),
        )],
        ended: Some(Ending {
            by: "alice-tag-2".to_string(),
            at: Instants { sent_ms: 3000, delivered_ms: Some(3100) },
        }),
        opening_unseen: false,
    });
    let report = checked(spurt(BOB, ALICE, 0xb, 0, 45, 2300), signalling);
    let after = only(&report);
    assert_eq!((after.kind, after.count), (Kind::AfterEnd, 4));
    assert_eq!(after.fact, "sent 20 ms after the session ended");
}

/// Alice holds at 2000 (sendonly, bob has it at 2100) and bob answers
/// recvonly at 2200; she resumes at 4000 and bob answers sendrecv at 4200.
/// Bob stops with his answer to the hold, which holds from then (RFC 3264
/// §4, §6.1), and sends again with his answer to the resume; alice sends
/// throughout; RTCP goes on both ways.
fn hold_and_resume() -> Signalling {
    call(
        None,
        vec![
            answered(
                described(ALICE_END, ALICE, 2000, Direction::SendOnly),
                described(BOB_END, BOB, 2200, Direction::RecvOnly),
            ),
            answered(
                described(ALICE_END, ALICE, 4000, Direction::SendRecv),
                described(BOB_END, BOB, 4200, Direction::SendRecv),
            ),
        ],
    )
}

#[test]
fn a_hold_and_its_resume_trip_no_rule() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 250, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 90, 300));
    sent.extend(spurt(BOB, ALICE, 0xb, 90, 20, 4200));
    sent.push(crate::rtcp::report_of(3000, "198.51.100.20:5005", "192.0.2.10:49171", 0xb));
    assert_eq!(kinds(&checked(sent, hold_and_resume())), []);
}

#[test]
fn a_packet_in_the_millisecond_of_the_answer_that_closes_its_direction_trips_no_rule() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 250, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 96, 300));
    assert_eq!(sent.iter().filter(|s| s.at_ms == 2200).count(), 2, "bob's last at his answer");
    assert_eq!(kinds(&checked(sent, hold_and_resume())), []);
}

/// Bob's answer at 200 opens his direction and the one at 300 closes it, both
/// within the grace of 200 ms before the packets he sent under the first.
#[test]
fn a_packet_sent_while_its_direction_was_open_under_a_grace_long_trips_no_rule() {
    let held = answered(
        described(ALICE_END, ALICE, 210, Direction::SendOnly),
        described(BOB_END, BOB, 300, Direction::RecvOnly),
    );
    let spoken = |packets| {
        let options = Options {
            formats: formats(),
            signalling: Some(call(None, vec![held.clone()])),
            tolerance: Tolerance { grace_ms: 200, ..Tolerance::EXACT },
            ..Options::assert_exact()
        };
        let sent = spurt(BOB, ALICE, 0xb, 0, packets, 200);
        check(&MediaTrace::new(records(sent)), options)
    };
    assert_eq!(kinds(&spoken(8)), [], "the last at 340");
    let past = spoken(30);
    assert_eq!((only(&past).kind, only(&past).at_ms), (Kind::DirectionClosed, 500));
}

/// Alice takes payload type 0 from bob's answer at 300 to the one at 400 alone,
/// within the grace of 200 ms before the packets he sent of it.
#[test]
fn a_payload_type_listed_for_less_than_the_grace_trips_no_rule_within_it() {
    let listing = |payload_type, asked_ms, answered_ms| {
        let offer = Description {
            payload_types: vec![PayloadType::new(payload_type).unwrap()],
            ..described(ALICE_END, ALICE, asked_ms, Direction::SendRecv)
        };
        answered(offer, described(BOB_END, BOB, answered_ms, Direction::SendRecv))
    };
    let mut signalling = call(None, vec![listing(0, 210, 300), listing(8, 310, 400)]);
    signalling.sessions[0].exchanges[0] = listing(8, 0, 200);
    let spoken = |packets| {
        let options = Options {
            formats: formats(),
            signalling: Some(signalling.clone()),
            tolerance: Tolerance { grace_ms: 200, ..Tolerance::EXACT },
            ..Options::assert_exact()
        };
        check(&MediaTrace::new(records(spurt(BOB, ALICE, 0xb, 0, packets, 300))), options)
    };
    assert_eq!(kinds(&spoken(11)), [], "the last at 500");
    let past = spoken(30);
    assert_eq!((only(&past).kind, only(&past).at_ms), (Kind::PayloadTypeOutside, 600));
}

#[test]
fn a_packet_a_millisecond_after_the_answer_that_closes_its_direction_fails_a_test() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 250, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 95, 300));
    sent.extend(spurt(BOB, ALICE, 0xb, 95, 1, 2201));
    let report = checked(sent, hold_and_resume());
    let closed = only(&report);
    assert_eq!((closed.kind, closed.at_ms), (Kind::DirectionClosed, 2201));
}

/// Alice's first offer is send-only at 0 and bob answers it receive-only
/// at 200: no exchange opened his direction before, so the millisecond his
/// answer leaves in allows him nothing, whatever the grace.
fn closed_from_the_first_answer(grace_ms: u64) -> rtp_rules::Report {
    let first = answered(
        described(ALICE_END, ALICE, 0, Direction::SendOnly),
        described(BOB_END, BOB, 200, Direction::RecvOnly),
    );
    let signalling = Signalling {
        sessions: vec![Session { exchanges: vec![first], ended: None, opening_unseen: false }],
    };
    let options = Options {
        formats: formats(),
        signalling: Some(signalling),
        tolerance: Tolerance { grace_ms, ..Tolerance::EXACT },
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records(spurt(BOB, ALICE, 0xb, 0, 1, 200))), options)
}

#[test]
fn a_packet_in_the_millisecond_of_a_first_answer_that_closes_its_direction_fails_a_test() {
    for grace_ms in [0, 80] {
        let report = closed_from_the_first_answer(grace_ms);
        let closed = only(&report);
        assert_eq!((closed.kind, closed.at_ms), (Kind::DirectionClosed, 200), "grace {grace_ms}");
    }
}

#[test]
fn rtp_through_a_hold_fails_a_test() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 250, 300);
    sent.extend(spurt(BOB, ALICE, 0xb, 0, 200, 300));
    let report = checked(sent, hold_and_resume());
    let closed = only(&report);
    assert_eq!((closed.kind, closed.level), (Kind::DirectionClosed, Level::Gate));
    assert_eq!(closed.at_ms, 2220, "from his first packet past the millisecond of his answer");
    assert_eq!(
        closed.fact,
        "198.51.100.20:5004 to 192.0.2.10:49170: its source's description is recvonly"
    );
}

#[test]
fn a_payload_type_the_takers_description_does_not_list_fails_a_test() {
    let mut sent = spurt(ALICE, BOB, 0xa, 0, 5, 300);
    let pcma =
        Rtp { ssrc: 0xa, seq: 1005, timestamp: 8000 + 8 * 400, payload_type: 8, marker: false };
    sent.push(hand(400, ALICE, BOB, pcma, 0xd5));
    let report = checked(sent, call(None, vec![]));
    let outside = only(&report);
    assert_eq!((outside.kind, outside.level), (Kind::PayloadTypeOutside, Level::Gate));
    assert_eq!(outside.fact, "payload type 8, which its taker's description does not list");
    assert_eq!(outside.to, addr(BOB));
}
