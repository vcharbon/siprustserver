//! The last provisional a dialled INVITE received (RFC 3261 §8.1.3.2).

use crate::common::representative_call;
use call::helpers::{record_dialled_invite_final, record_dialled_provisional};
use call::model::Call;

/// A dialled INVITE keeps the last provisional it received until its final:
/// a `100`, a response to another INVITE on the leg and one past the final
/// leave it.
#[test]
fn a_dialled_invite_keeps_its_last_provisional_until_its_final() {
    let mut call = representative_call();
    let last = |c: &Call| c.b_legs[0].outbound_invite().and_then(|i| i.last_provisional);
    assert_eq!(last(&call), None);
    record_dialled_provisional(&mut call, "b-1", 1, 100);
    assert_eq!(last(&call), None, "a 100 tells nothing of the call");
    record_dialled_provisional(&mut call, "b-1", 1, 180);
    record_dialled_provisional(&mut call, "b-1", 1, 183);
    assert_eq!(last(&call), Some(183));
    record_dialled_provisional(&mut call, "b-1", 2, 181);
    assert_eq!(last(&call), Some(183), "a re-INVITE's provisional");
    record_dialled_invite_final(&mut call, "b-1", 1, 486, 0);
    record_dialled_provisional(&mut call, "b-1", 1, 182);
    assert_eq!(last(&call), Some(183), "past the final");
}
