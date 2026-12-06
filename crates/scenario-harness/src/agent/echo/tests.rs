use super::*;

const PEER: &str = "127.0.0.1:5080";

fn final_486() -> Vec<u8> {
    b"SIP/2.0 486 Busy Here\r\n\
      Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-1\r\n\
      To: <sip:bob@127.0.0.1>;tag=bob-1\r\n\
      Call-ID: call-1\r\n\
      CSeq: 1 INVITE\r\n\r\n"
        .to_vec()
}

fn ack() -> Vec<u8> {
    b"ACK sip:bob@127.0.0.1 SIP/2.0\r\n\
      Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-1\r\n\
      To: <sip:bob@127.0.0.1>;tag=bob-1\r\n\
      Call-ID: call-1\r\n\
      CSeq: 1 ACK\r\n\r\n"
        .to_vec()
}

/// An answerer that acknowledges every copy of the echo peer's final loops
/// with it: the peer echoes the final [`ECHO_CAP`] times, then notes that
/// final as the overrun and echoes it no more.
#[test]
fn an_answerer_acknowledging_every_copy_reaches_the_cap() {
    let mut echoes = Echoes::default();
    echoes.on_outbound(&final_486(), PEER.parse().unwrap());
    let drawn = (0..ECHO_CAP + 5).filter(|_| echoes.on_inbound(&ack()).is_some()).count();
    assert_eq!(drawn, ECHO_CAP as usize, "echoes up to the cap");
    assert_eq!(echoes.tally.echoes, ECHO_CAP);
    assert_eq!(echoes.tally.overrun.as_deref(), Some("SIP/2.0 486 Busy Here"));
}

/// A reaction to a message the peer never sent draws no echo.
#[test]
fn an_ack_of_no_final_sent_draws_no_echo() {
    let mut echoes = Echoes::default();
    assert!(echoes.on_inbound(&ack()).is_none());
    assert_eq!((echoes.tally.echoes, echoes.tally.overrun), (0, None));
}
