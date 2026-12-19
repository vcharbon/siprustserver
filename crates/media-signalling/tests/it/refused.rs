//! An answer that refuses the offered audio stream, its line on port 0 (RFC
//! 3264 §6). A provisional's states nothing to the early dialogs: no rank
//! raised, no dialog made attachable, no address, as the B2BUA's anchor
//! reads it. A final answer's is an answer: its exchange closes, with no
//! address in force.

use rtp_rules::{Kind, Report};

use crate::judged::{
    addr, failing, judged, kept, relayed, sdp, signalling, spurt, ALICE, ALICE_LEG, ALICE_SESSION,
    FORK_A, RELAY_LEG, RELAY_SESSION, SIDE_A, SIDE_B,
};

/// A description at `ip` whose only audio stream is refused.
fn refusing(ip: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n"
    )
}

/// Fork A's 183 at 100 states its stream and is attached for side B; the
/// relay's 183 toward alice at 210 states side A; fork B's 183 at 300
/// refuses the only audio stream. Fork A sends from 600 to 700 and the
/// relay keeps all of it: fork B states no stream, fork A stays attached,
/// and the relay owed its packets.
#[test]
fn a_fork_refusing_the_audio_stream_leaves_the_relay_owing_the_one_attached() {
    let to_b = "<sip:b@example.com>;tag=fork-b";
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 210),
        (
            RELAY_SESSION,
            RELAY_LEG.carrying("SIP/2.0 183 Progress", to_b, &[], refusing("198.51.100.30")),
            300,
        ),
    ]);
    let report = judged(spurt(FORK_A, SIDE_B, 0xa, (600, 700)), signalling, true);
    assert_eq!(failing(&report), [(Kind::PassThroughNotForwarded, addr(SIDE_B))]);
    assert_eq!(kept(&report), [(Kind::PassThroughNotForwarded, addr(FORK_A), 5)]);
}

/// Fork A's 183 at 100 states its stream and is attached for side B; fork
/// B's reliable 183 at 300 refuses the only audio stream (RFC 3262: its
/// answer), and fork B's 200 at 1000 repeats no description: fork B won
/// with that refusal, so nothing is in force for side B. The relay that
/// still sends alice's media to fork A from 1500 is charged.
#[test]
fn a_fork_winning_with_the_refusal_its_reliable_183_answered_leaves_nothing_in_force() {
    let to_b = "<sip:b@example.com>;tag=fork-b";
    let reliable = ["Require: 100rel", "RSeq: 1"];
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 210),
        (
            RELAY_SESSION,
            RELAY_LEG.carrying("SIP/2.0 183 Progress", to_b, &reliable, refusing("198.51.100.30")),
            300,
        ),
        (RELAY_SESSION, RELAY_LEG.response("200 OK", "fork-b", &[], None), 1000),
    ]);
    let alice = spurt(ALICE, SIDE_A, 0xa, (1500, 1600));
    let to_fork_a = relayed(&alice, SIDE_B, FORK_A);
    let report = judged([alice, to_fork_a].concat(), signalling, true);
    let charged = [(Kind::AddressNotInForce, addr(SIDE_B))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
}

/// Alice's leg alone: her INVITE at 0, then `answers`, each at its instant.
/// The relay's side A sends to her from 600 to 700, after the last one.
fn side_a_sends_after(answers: Vec<(Vec<u8>, u64)>) -> Report {
    let invite = (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0);
    let at_alice = answers.into_iter().map(|(raw, at)| (ALICE_SESSION, raw, at));
    let messages: Vec<(u8, Vec<u8>, u64)> = std::iter::once(invite).chain(at_alice).collect();
    judged(spurt(SIDE_A, ALICE, 0xa, (600, 700)), signalling(&messages), false)
}

/// The relay's 200 to alice's INVITE, refusing the only audio stream.
fn refusing_200() -> Vec<u8> {
    let to = "<sip:b@example.com>;tag=relay-a";
    ALICE_LEG.carrying("SIP/2.0 200 OK", to, &[], refusing("203.0.113.1"))
}

/// A 200 refusing the only audio stream, alone, answers the offer: its
/// exchange holds an answer that states no address.
#[test]
fn a_2xx_refusing_the_audio_stream_answers_the_offer() {
    let read = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (ALICE_SESSION, refusing_200(), 100),
    ]);
    let answers: Vec<_> =
        read.sessions[0].exchanges.iter().map(|x| x.answer().map(|a| a.rtp)).collect();
    assert_eq!(answers, [Some(None)]);
}

/// After a 183 of its dialog that stated side A, the 200 refusing the only
/// audio stream answers the offer: no address is in force from it, so what
/// side A sends to alice after it is sent from an address out of force.
#[test]
fn a_2xx_refusing_the_audio_stream_after_a_183_answers_the_offer() {
    let stated = ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A));
    let report = side_a_sends_after(vec![(stated, 100), (refusing_200(), 300)]);
    let charged = [(Kind::AddressNotInForce, addr(SIDE_A))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
}

/// Alice's call answered at 100 at side A; her re-INVITE at 300, offering
/// her address again, is answered at 400 by a 200 refusing the only audio
/// stream: no address is in force from it.
#[test]
fn a_reinvites_answer_refusing_the_audio_stream_answers_the_offer() {
    let to = "<sip:b@example.com>;tag=relay-a";
    let reoffer = sdp(ALICE).replace("o=- 1 1", "o=- 1 2");
    let answers = vec![
        (ALICE_LEG.response("200 OK", "relay-a", &[], Some(SIDE_A)), 100),
        (ALICE_LEG.numbered(2, "INVITE sip:b@example.com SIP/2.0", to, &[], reoffer), 300),
        (ALICE_LEG.numbered(2, "SIP/2.0 200 OK", to, &[], refusing("203.0.113.1")), 400),
    ];
    let report = side_a_sends_after(answers);
    let charged = [(Kind::AddressNotInForce, addr(SIDE_A))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
}
