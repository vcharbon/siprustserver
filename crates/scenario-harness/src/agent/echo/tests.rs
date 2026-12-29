use super::policy::REFUSED_INVITE_WINDOW;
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
    let drawn =
        (0..ECHO_CAP + 5).filter(|_| echoes.on_inbound(&ack(), Duration::ZERO).is_some()).count();
    assert_eq!(drawn, ECHO_CAP as usize, "echoes up to the cap");
    assert_eq!(echoes.tally.echoes, ECHO_CAP);
    assert_eq!(echoes.tally.overrun.as_deref(), Some("SIP/2.0 486 Busy Here"));
}

/// A request of CSeq `cseq` on a dialog its answerer may no longer hold.
fn in_dialog_request(cseq: &str) -> Vec<u8> {
    let method = cseq.split(' ').nth(1).expect("a CSeq method");
    format!(
        "{method} sip:127.0.0.1:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-p1\r\n\
         To: <sip:alice@127.0.0.1>;tag=a-9\r\n\
         Call-ID: stray-1\r\n\
         CSeq: {cseq}\r\n\r\n"
    )
    .into_bytes()
}

fn final_to(status: &str, cseq: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status}\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-p1\r\n\
         To: <sip:alice@127.0.0.1>;tag=a-9\r\n\
         Call-ID: stray-1\r\n\
         CSeq: {cseq}\r\n\r\n"
    )
    .into_bytes()
}

/// A request a 481 answered is never echoed, whatever the method, however
/// often the 481 comes: its answerer may answer each copy statelessly.
/// Another final to the same request is.
#[test]
fn a_request_a_481_answered_is_never_echoed() {
    for cseq in ["2 PRACK", "3 NOTIFY", "4 INVITE"] {
        let mut echoes = Echoes::default();
        echoes.on_outbound(&in_dialog_request(cseq), PEER.parse().unwrap());
        let no_such = final_to("481 Call/Transaction Does Not Exist", cseq);
        assert!(
            (0..ECHO_CAP + 1).all(|_| echoes.on_inbound(&no_such, Duration::ZERO).is_none()),
            "{cseq}"
        );
        assert_eq!((echoes.tally.echoes, echoes.tally.overrun.as_deref()), (0, None), "{cseq}");
        let other = final_to("500 Server Internal Error", cseq);
        assert!(echoes.on_inbound(&other, Duration::ZERO).is_some(), "{cseq}: another final");
    }
}

fn invite_or_its_final(start: &str) -> Vec<u8> {
    format!(
        "{start}\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK-r1\r\n\
         From: <sip:alice@127.0.0.1>;tag=a-1\r\n\
         To: <sip:bob@127.0.0.1>\r\n\
         Call-ID: refused-1\r\n\
         CSeq: 1 INVITE\r\n\r\n"
    )
    .into_bytes()
}

/// A final is echoed on each ACK up to 64·T1 past its first send, a copy the
/// peer itself sends since included, and never after: an answerer answering
/// each echo of a long call does not reach the cap (RFC 3261 §13.3.1.4).
#[tokio::test(start_paused = true)]
async fn a_final_is_echoed_no_later_than_64_t1_past_its_first_send() {
    let (mut echoes, pace) = (Echoes::default(), Duration::from_secs(1));
    echoes.on_outbound(&final_486(), PEER.parse().unwrap());
    let mut drawn = 0;
    for _ in 0..2 * ECHO_CAP {
        tokio::time::advance(pace).await;
        echoes.on_outbound(&final_486(), PEER.parse().unwrap());
        drawn += u32::from(echoes.on_inbound(&ack(), pace).is_some());
    }
    assert_eq!(drawn, 31, "the last leaves at 32 s");
    assert_eq!((echoes.tally.echoes, echoes.tally.overrun), (31, None));
}

/// An INVITE a non-2xx final answered is echoed on each such final within
/// the window past the first, never after: its answerer keeps no
/// transaction to absorb a later copy (RFC 3261 §17.2.1, Timer I).
#[tokio::test(start_paused = true)]
async fn a_refused_invite_is_echoed_only_within_its_window() {
    let mut echoes = Echoes::default();
    echoes.on_outbound(
        &invite_or_its_final("INVITE sip:bob@127.0.0.1 SIP/2.0"),
        PEER.parse().unwrap(),
    );
    let busy = invite_or_its_final("SIP/2.0 486 Busy Here");
    assert!(echoes.on_inbound(&busy, Duration::ZERO).is_some(), "the first refusal");
    tokio::time::advance(REFUSED_INVITE_WINDOW).await;
    assert!(echoes.on_inbound(&busy, Duration::ZERO).is_some(), "a copy at the window's end");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(echoes.on_inbound(&busy, Duration::ZERO).is_none(), "a copy past the window");
    assert_eq!(echoes.tally.echoes, 2);
}

/// A reaction to a message the peer never sent draws no echo.
#[test]
fn an_ack_of_no_final_sent_draws_no_echo() {
    let mut echoes = Echoes::default();
    assert!(echoes.on_inbound(&ack(), Duration::ZERO).is_none());
    assert_eq!((echoes.tally.echoes, echoes.tally.overrun), (0, None));
}
