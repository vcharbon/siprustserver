//! The anchor a tagged dialog's first in-dialog request is measured from
//! (RFC 3261 §12.2.1.1).

use super::*;

/// A forked dialog's FIRST in-dialog request must be exactly the
/// dialog-creating INVITE's CSeq + 1: a PRACK at 3 off an INVITE at 1 skips
/// a number.
#[test]
fn a_fork_first_request_off_the_invite_baseline_is_violated() {
    let msgs = [
        req(1_000, "INVITE", 1, "z9hG4bK-i", None),
        req(2_000, "PRACK", 3, "z9hG4bK-p", Some("fork1")),
    ];
    let f = order(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::CseqNotContiguous { cseq, prior_cseq, .. }) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((*cseq, *prior_cseq), (3, 1), "measured off the INVITE anchor");
}

/// The per-To-tag split hides a first in-dialog request that reuses the
/// INVITE's own number — the anchor test is what catches it, and a CSeq
/// BELOW the anchor (CSeq 0 always) the same way.
#[test]
fn a_first_request_at_or_below_the_anchor_never_advanced() {
    let reuse = [
        req(1_000, "INVITE", 1, "z9hG4bK-i", None),
        req(2_000, "INFO", 1, "z9hG4bK-info", Some("btag")),
    ];
    let f = order(&reuse);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::CseqNotContiguous { cseq, prior_cseq, .. }) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((*cseq, *prior_cseq), (1, 1), "at the anchor: it did not advance");

    let regressed = [
        req(1_000, "INVITE", 5, "z9hG4bK-i", None),
        req(2_000, "BYE", 3, "z9hG4bK-b", Some("btag")),
    ];
    assert_eq!(order(&regressed).len(), 1, "a CSeq that went backwards");

    let zero = [
        req(1_000, "INVITE", 1, "z9hG4bK-i", None),
        req(2_000, "INFO", 0, "z9hG4bK-info", Some("btag")),
    ];
    assert_eq!(order(&zero).len(), 1, "CSeq 0 is below any ≥1 anchor");
}

/// A deferred-auth §22.2 retry leaves BOTH attempts dialog-creating (the
/// 401 established no dialog), so the empty-To-tag bucket holds `{1,2}`.
/// The confirmed dialog anchors on the attempt that ESTABLISHED it (2) —
/// folding the abandoned attempt (1) would fabricate a `[1,3]` gap — while
/// a real skip past the establishing attempt still surfaces.
#[test]
fn an_auth_retry_anchors_on_the_establishing_attempt() {
    let clean = [
        req(1_000, "INVITE", 1, "z9hG4bK-i1", None),
        req(2_000, "ACK", 1, "z9hG4bK-a1", Some("btag")),
        req(3_000, "INVITE", 2, "z9hG4bK-i2", None),
        req(4_000, "ACK", 2, "z9hG4bK-a2", Some("btag")),
        req(5_000, "BYE", 3, "z9hG4bK-b", Some("btag")),
    ];
    assert!(order(&clean).is_empty(), "{:?}", order(&clean));

    let skipped = [
        req(1_000, "INVITE", 1, "z9hG4bK-i1", None),
        req(2_000, "INVITE", 2, "z9hG4bK-i2", None),
        req(3_000, "BYE", 4, "z9hG4bK-b", Some("btag")),
    ];
    let f = order(&skipped);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::CseqNotContiguous { cseq, prior_cseq, .. }) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((*cseq, *prior_cseq), (4, 2), "the +2 gap off the RESENT INVITE");
}

/// `m` under the To tag `tag`.
fn under(mut m: Msg, tag: &str) -> Msg {
    m.to_tag = Some(tag.to_string());
    m
}

/// INVITE(1) answered 183 then 200 under `btag`, with `first` the dialog's
/// first in-dialog request; then, the dialog released, a new INVITE(2) on the
/// same From tag answered 200 under `ctag`.
fn reattempted(first: Msg) -> Vec<Msg> {
    vec![
        req(1_000, "INVITE", 1, "z9hG4bK-i1", None),
        rsp(2_000, 183, 1, "INVITE", "z9hG4bK-i1"),
        first,
        rsp(4_000, 200, 1, "INVITE", "z9hG4bK-i1"),
        in_dialog(5_000, "ACK", 1, "z9hG4bK-a1"),
        req(10_000, "INVITE", 2, "z9hG4bK-i2", None),
        under(rsp(11_000, 200, 2, "INVITE", "z9hG4bK-i2"), "ctag"),
        req(12_000, "ACK", 2, "z9hG4bK-a2", Some("ctag")),
        req(13_000, "BYE", 3, "z9hG4bK-b2", Some("ctag")),
    ]
}

/// A dialog anchors on the INVITE its own response answered: a later
/// dialog-creating INVITE on the same From tag is a new attempt, not the
/// first dialog's anchor.
#[test]
fn a_dialog_anchors_on_the_invite_its_response_answered() {
    let msgs = reattempted(in_dialog(3_000, "PRACK", 2, "z9hG4bK-p"));
    assert!(order(&msgs).is_empty(), "{:?}", order(&msgs));
}

/// A tag-less INFO inside the early dialog (its To tag missing) creates no
/// dialog: it stays an anchor, so the BYE after it continues the run.
#[test]
fn a_tagless_non_invite_request_stays_an_anchor() {
    let msgs = [
        req(1_000, "INVITE", 1, "z9hG4bK-i1", None),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i1"),
        req(3_000, "INFO", 2, "z9hG4bK-n", None),
        rsp(4_000, 200, 1, "INVITE", "z9hG4bK-i1"),
        in_dialog(5_000, "ACK", 1, "z9hG4bK-a1"),
        in_dialog(6_000, "BYE", 3, "z9hG4bK-b"),
    ];
    assert!(order(&msgs).is_empty(), "{:?}", order(&msgs));
}

/// Anchored on the INVITE its response answered, the first dialog's run is
/// still judged: a first request at the anchor, or past anchor + 1, fires.
#[test]
fn an_answered_anchor_still_judges_the_dialog_run() {
    for (cseq, prior) in [(1, 1), (3, 1)] {
        let msgs = reattempted(in_dialog(3_000, "PRACK", cseq, "z9hG4bK-p"));
        let f = order(&msgs);
        assert_eq!(f.len(), 1, "PRACK at {cseq}: {f:?}");
        let Decision::Violated(Evidence::CseqNotContiguous { cseq: at, prior_cseq, .. }) =
            &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert_eq!((*at, *prior_cseq), (cseq, prior), "measured off INVITE 1");
    }
}
