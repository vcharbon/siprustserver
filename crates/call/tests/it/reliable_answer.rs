//! The answer kept from a reliable provisional, for the 2xx that leaves it out
//! (RFC 3262 §5, RFC 3261 §13.2.1).

use crate::common;
use crate::model_helpers::{settled_call, B_TAG};
use call::helpers::reliable::{keep_reliable_answer, reliable_answer};
use call::helpers::{record_provisional, show_provisional, start_shown_ladder};
use call::{CSeq, ProvisionalId, RSeq};
use sip_retransmit::Class;

/// The provisional numbered `rseq` of the b-1 callee, to the INVITE `cseq`.
fn callees(cseq: u32, rseq: u32) -> ProvisionalId {
    ProvisionalId {
        leg: "b-1".into(),
        responder_tag: B_TAG.into(),
        invite_cseq: CSeq(cseq),
        rseq: RSeq(rseq),
    }
}

/// The answer a reliable provisional gave is its responder's to that very
/// INVITE, and none once it left toward the offerer reliably.
#[test]
fn a_reliable_answer_is_read_for_its_own_responder_and_invite() {
    let mut call = settled_call();
    let id = callees(1, 4711);
    record_provisional(&mut call, id.clone(), true);
    keep_reliable_answer(&mut call, &id, b"v=0");
    assert_eq!(reliable_answer(&call, "b-1", B_TAG, 1), Some(&b"v=0"[..]));
    assert_eq!(reliable_answer(&call, "b-1", "bf2", 1), None, "another fork's");
    assert_eq!(reliable_answer(&call, "b-1", B_TAG, 2), None, "a later INVITE's");
    record_provisional(&mut call, callees(2, 1), false);
    assert_eq!(reliable_answer(&call, "b-1", B_TAG, 2), None, "one describing nothing");

    let number = show_provisional(&mut call, &id, "a1", CSeq(1), true, RSeq(5)).unwrap();
    assert_eq!(reliable_answer(&call, "b-1", B_TAG, 1), Some(&b"v=0"[..]), "numbered, not sent");
    let emission =
        common::paced_emission(b"SIP/2.0 183", ("10.0.0.7", 5060), Class::ReliableProvisional, 0);
    assert!(start_shown_ladder(&mut call, "a1", number, emission));
    assert_eq!(reliable_answer(&call, "b-1", B_TAG, 1), None, "the offerer holds it");
}
