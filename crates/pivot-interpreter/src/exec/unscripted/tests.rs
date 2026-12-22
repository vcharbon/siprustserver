//! Which dialog verdicts [`refuses`] a request for.

use scenario_harness::dialogs::{DialogVerdict, VerdictKind};

use super::refuses;

fn refused(kind: VerdictKind) -> bool {
    refuses(&DialogVerdict {
        method: "INFO".into(),
        call_id: "c1".into(),
        from_tag: "sys-tag".into(),
        to_tag: "a1".into(),
        cseq: 3,
        terminating: false,
        kind,
        explained: None,
    })
}

fn backwards() -> Box<VerdictKind> {
    Box::new(VerdictKind::CseqBackwards { cseq: 3, last: 5 })
}

/// A CSeq gone backwards on a live dialog is dispatched, whether or not a
/// loss explains it.
#[test]
fn a_cseq_gone_backwards_is_not_refused_a_loss_explaining_it_or_not() {
    assert!(!refused(*backwards()));
    assert!(!refused(VerdictKind::LossExplained { broke: backwards() }));
}

/// A request crossing its dialog's end is refused, whatever its CSeq.
#[test]
fn a_cseq_gone_backwards_across_the_dialogs_end_is_refused() {
    assert!(refused(VerdictKind::Crossed { by: None, broke: Some(backwards()) }));
    assert!(refused(VerdictKind::Ended { by: None }));
}
