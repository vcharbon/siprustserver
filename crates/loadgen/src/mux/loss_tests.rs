use sip_message::sniff::identity;

use super::*;

/// A reliable `180` to INVITE CSeq 1 carrying RSeq `rseq`.
fn ringing(rseq: u32) -> Vec<u8> {
    format!(
        "SIP/2.0 180 Ringing\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-1\r\n\
         From: <sip:a@192.0.2.1>;tag=a1\r\n\
         To: <sip:b@192.0.2.2>;tag=b1\r\n\
         Call-ID: c1@192.0.2.1\r\n\
         CSeq: 1 INVITE\r\n\
         Require: 100rel\r\n\
         RSeq: {rseq}\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Under a cap of 2, a message loses two copies and its third passes,
/// whatever the rate draws; a reliable provisional of another RSeq is another
/// message (RFC 3262 §3).
#[test]
fn the_cap_bounds_the_lost_copies_of_one_message() {
    let faults = NetFaults { lost_copies_max: 2, ..NetFaults::default() };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9);
    let (first, second) = (ringing(1), ringing(2));
    let drops = |bytes: &[u8]| model.drops(&identity(bytes));
    assert_eq!([drops(&first), drops(&first), drops(&first)], [true, true, false]);
    assert!(drops(&second), "another RSeq, another message");
}

/// With no cap, every copy the rate draws is lost.
#[test]
fn no_cap_loses_every_drawn_copy() {
    let model = DropModel::new(1.0, 7, None).with_faults(NetFaults::default(), 9);
    let copy = ringing(1);
    assert!((0..5).all(|_| model.drops(&identity(&copy))));
}
