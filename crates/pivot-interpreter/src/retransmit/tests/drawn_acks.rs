//! The ACKs the repeats of a 2xx draw, held per dialog.

use super::*;

fn drawn(step: &str) -> DrawnAck {
    DrawnAck {
        step: step.into(),
        leg: "A".into(),
        wire: b"ACK\r\n".to_vec(),
        dst: "127.0.0.1:5060".parse().unwrap(),
        declared: true,
    }
}

/// One held ACK, of which the document states no copy, answers every repeat before it, and
/// a repeat past it finds the ACK to copy.
#[test]
fn a_held_ack_with_no_copy_stated_goes_out_once() {
    let key = ("c1".to_string(), 1, "b1".to_string());
    let mut acks = DrawnAcks::new();
    assert!(acks.repeat_sighted(key.clone()).is_none());
    assert_eq!(acks.sent(key.clone(), DrawnAck { declared: false, ..drawn("s8") }), 0);
    assert!(acks.repeat_sighted(key).is_some());
}

#[test]
fn a_repeat_sighted_before_the_ack_went_out_is_drawn_when_it_does() {
    let key = ("c1".to_string(), 1, "b1".to_string());
    let mut acks = DrawnAcks::new();
    // Two copies of the final arrive while the ACK is held.
    assert!(acks.repeat_sighted(key.clone()).is_none());
    assert!(acks.repeat_sighted(key.clone()).is_none());
    assert_eq!(acks.sent(key.clone(), drawn("s8")), 2, "both are owed at emission");
    // And a third repeat, after the hold, copies the datagram already sent.
    let copy = acks.repeat_sighted(key).expect("the ACK is out, so the repeat draws it");
    assert_eq!((copy.step.as_str(), copy.wire.as_slice()), ("s8", b"ACK\r\n".as_slice()));
}

#[test]
fn another_dialog_s_final_draws_nothing() {
    let mut acks = DrawnAcks::new();
    acks.sent(("c1".into(), 1, "b1".into()), drawn("s8"));
    // A forked 2xx confirms its own dialog: same Call-ID and CSeq, other tag.
    assert!(acks.repeat_sighted(("c1".into(), 1, "b2".into())).is_none());
    // As does the next transaction on the same dialog.
    assert!(acks.repeat_sighted(("c1".into(), 2, "b1".into())).is_none());
}
