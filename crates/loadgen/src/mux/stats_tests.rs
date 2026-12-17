use super::MuxStats;

/// A datagram of `start` line on Call-ID `c` at CSeq `cseq`.
fn datagram(start: &str, cseq: &str) -> Vec<u8> {
    format!("{start}\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK-1\r\nCall-ID: c\r\nCSeq: {cseq}\r\n\r\n")
        .into_bytes()
}

/// A late ACK makes the UAS re-send its INVITE's final until it arrives
/// (RFC 3261 §17.2.1): that final answers the copy, and a final to another
/// INVITE does not.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_final_re_sent_behind_a_late_ack_answers_a_copy() {
    let stats = MuxStats::new(4);
    let ack = datagram("ACK sip:a@h SIP/2.0", "7 ACK");
    stats.note_copy(&sip_message::sniff::identity(&ack));
    let answers = |raw: Vec<u8>| stats.answers_a_copy(&sip_message::sniff::identity(&raw));
    assert!(answers(datagram("SIP/2.0 500 Server Internal Error", "7 INVITE")));
    assert!(!answers(datagram("SIP/2.0 500 Server Internal Error", "8 INVITE")));
    assert!(!answers(datagram("SIP/2.0 200 OK", "7 BYE")));
}
