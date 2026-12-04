//! An answer that refuses the offered audio stream, its line on port 0 (RFC
//! 3264 §6). A provisional's states nothing to the early dialogs: no rank
//! raised, no dialog made attachable, no address, as the B2BUA's anchor
//! reads it.

use rtp_rules::Kind;

use crate::judged::{
    addr, failing, judged, kept, signalling, spurt, ALICE, ALICE_LEG, ALICE_SESSION, FORK_A,
    RELAY_LEG, RELAY_SESSION, SIDE_A, SIDE_B,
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
