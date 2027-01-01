//! An ACK lost with the connection it was sent on.

use super::*;

/// The node repeats its 200 for want of the ACK (RFC 3261 §13.3.1.4), the caller ACKs each
/// copy on its next connection (§13.2.2.4) and the call goes on to its end: the copies the
/// document states none of are all that fails the cell.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn an_ack_lost_with_its_connection_is_sent_again_for_each_copy_of_the_200() {
    let mut lane = Lane::from_tls("over-lost-ack", 100, false);
    let (batch, _, _) = cut_at_the_second_ack(&mut lane, Ack::Lost);

    let taken = batch.ran.recorded(1, "A", "in", "SIP/2.0 200 ", "INVITE");
    assert!(taken > 1, "the node repeats its 200: {taken}");
    assert_eq!(batch.ran.recorded(1, "A", "out", "ACK ", "ACK"), taken, "one ACK for each 200");
    assert_eq!(batch.ran.recorded(1, "B", "in", "BYE ", "BYE"), 1);
    assert_eq!(batch.ran.exits(), [0, 1, 0], "{}", batch.ran.stderr);
    let failures = failures(&batch.ran.bundles[1]);
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0]["failure"], "retransmit-count-mismatch");
    assert_eq!(failures[0]["step"], "s7");
}
