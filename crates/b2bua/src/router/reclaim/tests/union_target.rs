//! The remote target a union keeps of a dialog both diverged copies hold
//! ([`union_dialog`]): at the same peer sequence, the copy that settled the
//! peer's refresh, or took the answer to its own, holds the later target
//! (RFC 3261 §12.2.1.2, §12.2.2), whichever copy the union starts from.

use call::{Dialog, DialogState};

use super::super::diverged::union_dialog;

const FIRST: &str = "sip:alice@192.0.2.10:5060";
const MOVED: &str = "sip:alice@192.0.2.11:5062";

/// The confirmed dialog both copies read up to the peer's request numbered
/// 3, its target the peer's first Contact.
fn read_to_3() -> Dialog {
    let mut d = Dialog::new("ours", "theirs", DialogState::Confirmed, 2);
    d.peer_cseq = Some(3);
    d.remote_target = FIRST.into();
    d
}

/// The union of `base` with `other` folded in, and of `other` with `base`.
fn both_ways(base: &Dialog, other: &Dialog) -> [Dialog; 2] {
    let (mut one, mut two) = (base.clone(), other.clone());
    union_dialog(&mut one, other);
    union_dialog(&mut two, base);
    [one, two]
}

/// Both copies took the peer's re-INVITE 3 from a new Contact; one sent its
/// 2xx, settling it. The union holds the new target and no pending refresh.
#[test]
fn a_settled_received_refresh_wins_a_peer_sequence_tie() {
    let mut pending = read_to_3();
    pending.note_refresh(3, "INVITE", MOVED.into());
    let mut settled = pending.clone();
    settled.settle_refresh(3, "INVITE", true);

    for union in both_ways(&pending, &settled) {
        assert_eq!(union.remote_target, MOVED, "the settled refresh's Contact");
        assert!(union.pending_targets.is_empty(), "nothing left pending");
    }
}

/// One copy re-INVITEd the peer and took its 2xx naming a new Contact; the
/// other did not. Neither peer sequence moved: the union holds the new target.
#[test]
fn a_taken_sent_refresh_wins_a_peer_sequence_tie() {
    let before = read_to_3();
    let mut taken = before.clone();
    taken.our_cseq += 1;
    taken.take_target(MOVED.into());

    for union in both_ways(&before, &taken) {
        assert_eq!(union.remote_target, MOVED, "the Contact of the 2xx taken");
    }
}
