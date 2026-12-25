//! The REFER facts a union keeps of a dialog both diverged copies hold
//! ([`union_dialog`]), whichever copy the union starts from: every implicit
//! subscription either copy is the subscriber of (RFC 3515 §2.4.4), in the
//! order their REFERs left, ended where either copy saw it end (RFC 6665
//! §4.1.3); and the lower of the two peer first REFERs, the one a NOTIFY
//! naming no `id` reports (RFC 3515 §2.4.6).

use call::{Dialog, DialogState, Subscribed};

use super::super::diverged::union_dialog;

/// The confirmed dialog both copies hold.
fn confirmed() -> Dialog {
    Dialog::new("ours", "theirs", DialogState::Confirmed, 2)
}

/// The subscription a REFER relayed at `refer_cseq` opened, which arrived
/// at `origin_cseq` on its originator's dialog.
fn relayed_refer(refer_cseq: i64, origin_cseq: i64) -> Subscribed {
    Subscribed { refer_cseq, origin_cseq: Some(origin_cseq), ended: false }
}

/// The union of `base` with `other` folded in, and of `other` with `base`.
fn both_ways(base: &Dialog, other: &Dialog) -> [Dialog; 2] {
    let (mut one, mut two) = (base.clone(), other.clone());
    union_dialog(&mut one, other);
    union_dialog(&mut two, base);
    [one, two]
}

/// One copy relayed a REFER the other never read: the union holds its
/// subscription, named by its CSeq and as the dialog's first REFER.
#[test]
fn a_subscription_only_one_copy_holds_is_kept() {
    let before = confirmed();
    let mut relayed = before.clone();
    relayed.our_cseq = 3;
    relayed.subscribed.push(relayed_refer(3, 7));

    for union in both_ways(&before, &relayed) {
        assert!(union.holds_subscribed("refer", Some("3")), "named by its CSeq");
        assert!(union.holds_subscribed("refer", None), "the dialog's first REFER");
        assert_eq!(union.subscribed_origin("refer", None), Some(7), "its originator's id");
    }
}

/// One copy read the NOTIFY that ended the subscription, the other did not:
/// the union holds it once, ended.
#[test]
fn a_subscription_ended_on_either_copy_stays_ended() {
    let mut live = confirmed();
    live.subscribed.push(relayed_refer(3, 7));
    let mut ended = live.clone();
    ended.subscribed[0].ended = true;

    for union in both_ways(&live, &ended) {
        assert!(!union.holds_subscribed("refer", Some("3")), "ended");
        assert_eq!(union.subscribed.len(), 1, "one subscription");
    }
}

/// Each copy relayed its own REFER, at its own CSeq: the union holds both,
/// and a NOTIFY naming no `id` reports the one that left first.
#[test]
fn the_refer_that_left_first_is_the_dialogs_first_whichever_copy_relayed_it() {
    let before = confirmed();
    let mut early = before.clone();
    early.subscribed.push(relayed_refer(3, 7));
    let mut late = before.clone();
    late.subscribed.push(relayed_refer(4, 9));

    for union in both_ways(&early, &late) {
        assert_eq!(union.subscribed_origin("refer", None), Some(7), "the first REFER");
        assert_eq!(union.subscribed_origin("refer", Some("4")), Some(9), "the later one");
    }
}

/// The peer's first REFER is the lower of the two copies took; a copy that
/// took none leaves the other's.
#[test]
fn the_peers_first_refer_is_the_lower_either_copy_took() {
    let before = confirmed();
    let mut took = before.clone();
    took.peer_first_refer = Some(4);
    let mut later = before.clone();
    later.peer_first_refer = Some(6);

    for union in both_ways(&before, &took) {
        assert_eq!(union.peer_first_refer, Some(4), "the one copy's");
    }
    for union in both_ways(&took, &later) {
        assert_eq!(union.peer_first_refer, Some(4), "the lower");
    }
}
