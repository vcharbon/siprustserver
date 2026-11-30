//! The dialog table's verdicts on a lane whose places it stamps as it goes,
//! as a load call's loss-fact store has it: its own arrivals and ends read
//! against the places of the copies lost.

use super::*;

/// A confirmed UAS on a lane whose places it stamps, now at `now`, that
/// read a copy of each request `lost` names (CSeq, method) of the caller's
/// lost on its way, at places 0, 1, … in order.
fn stamping_uas(lost: &[(u32, &'static str)], now: &Arc<AtomicU64>) -> DialogTable {
    let mut t = ringing_uas(BackwardsCseq::Verdict);
    let lost = lost.iter().map(|&(c, m)| (c, m, "A1", "B1")).collect();
    t.set_losses(Lane { lost, learned: None, now: Some(now.clone()) }.vantage());
    t.note_sent_response(&response(200, "INVITE", 1, "A1", "B1"), 0);
    t
}

/// RFC 3261 §15.1.1, §12.2.2, on a lane the table stamps (a load call's
/// store): the caller's PRACK numbered 3 on a dialog her BYE numbered 2
/// ended, its first copy lost at place 0, is explained when the UAS took the
/// BYE after it; lost no earlier than the UAS took the BYE, she sent it after
/// her own BYE, a finding; with no copy lost it is a finding too.
#[test]
fn a_request_on_a_dialog_the_peers_bye_ended_is_read_against_the_stamp() {
    for (lost, bye_at, explained) in [
        (&[(3, "PRACK")][..], 5, Some(Explanation::Explained)),
        (&[(3, "PRACK")][..], 0, None),
        (&[][..], 5, None),
    ] {
        let now = Arc::new(AtomicU64::new(bye_at));
        let mut t = stamping_uas(lost, &now);
        assert_eq!(t.judge_received(&request("BYE", 2, "A1", Some("B1")), 0, PEER), None);
        t.note_sent_response(&response(200, "BYE", 2, "A1", "B1"), 0);
        now.store(9, Ordering::SeqCst);
        let v = t.judge_received(&request("PRACK", 3, "A1", Some("B1")), 0, PEER).expect("refused");
        let kind = match explained {
            Some(_) => VerdictKind::Crossed { by: None, broke: None },
            None => VerdictKind::Ended { by: None },
        };
        assert_eq!((v.kind, v.explained), (kind, explained), "BYE at {bye_at}, lost {lost:?}");
    }
}

/// The same on a dialog the UAS's own BYE ended, the caller's PRACK numbered
/// 2: a first copy lost before the BYE left is explained; one lost after it
/// can't tell, since the caller may have sent it before the BYE reached her,
/// and is still excused.
#[test]
fn a_request_on_a_dialog_the_uas_own_bye_ended_is_read_against_the_stamp() {
    for (bye_at, explained) in [(5, Explanation::Explained), (0, Explanation::CannotTell)] {
        let now = Arc::new(AtomicU64::new(bye_at));
        let mut t = stamping_uas(&[(2, "PRACK")], &now);
        t.note_sent_request(&uas_bye());
        t.note_received_response(&uas_bye_ok(), 0);
        now.store(9, Ordering::SeqCst);
        let v = t.judge_received(&request("PRACK", 2, "A1", Some("B1")), 0, PEER).expect("refused");
        let crossed = VerdictKind::Crossed { by: None, broke: None };
        assert_eq!((v.kind, v.explained), (crossed, Some(explained)), "BYE at {bye_at}");
    }
}

/// On a lane the table stamps, no record says when the peer learned of a
/// final: a request on a dialog the UAS's own 487 ended, the peer shown to
/// have seen it, is a finding whatever copy of it was lost.
#[test]
fn a_request_on_a_dialog_a_final_ended_is_never_explained_on_a_stamping_lane() {
    let now = Arc::new(AtomicU64::new(5));
    let mut t = ringing_uas(BackwardsCseq::Verdict);
    let lost = vec![(2, "UPDATE", "A1", "B1")];
    t.set_losses(Lane { lost, learned: None, now: Some(now) }.vantage());
    t.note_sent_response(&response(487, "INVITE", 1, "A1", "B1"), 0);
    assert_eq!(t.judge_received(&request("ACK", 1, "A1", Some("B1")), 0, PEER), None);
    let v = t.judge_received(&request("UPDATE", 2, "A1", Some("B1")), 0, PEER).expect("a verdict");
    assert_eq!((v.kind, v.explained), (VerdictKind::Ended { by: Some(487) }, None));
}

/// RFC 3261 §12.2.2, §17.1.2.2, on a lane the table stamps: the caller's
/// PRACK numbered 2, its copy lost at place 0, goes backwards behind the
/// UPDATE numbered 3; explained when the UPDATE arrived after the loss, a
/// finding when it arrived in the loss's place.
#[test]
fn a_cseq_gone_backwards_is_read_against_the_stamped_higher_arrival() {
    for (update_at, explained) in [(5, true), (0, false)] {
        let now = Arc::new(AtomicU64::new(update_at));
        let mut t = stamping_uas(&[(2, "PRACK")], &now);
        let skip = t.judge_received(&request("UPDATE", 3, "A1", Some("B1")), 0, PEER);
        assert!(skip.is_some_and(|v| !v.kind.is_finding()), "the skip over the lost PRACK");
        now.store(9, Ordering::SeqCst);
        let v = t.judge_received(&request("PRACK", 2, "A1", Some("B1")), 0, PEER).expect("back");
        let back = VerdictKind::CseqBackwards { cseq: 2, last: 3 };
        let (kind, why) = match explained {
            true => {
                (VerdictKind::LossExplained { broke: Box::new(back) }, Some(Explanation::Explained))
            }
            false => (back, None),
        };
        assert_eq!((v.kind, v.explained), (kind, why), "UPDATE at {update_at}");
    }
}

/// A request crossing the UAS's own final the peer has not shown it saw is
/// judged as on the early dialog, and carries the explanation of the rule it
/// broke there: a skip over requests all lost.
#[test]
fn a_crossing_verdict_carries_the_explanation_of_the_rule_it_broke() {
    let now = Arc::new(AtomicU64::new(5));
    let mut t = ringing_uas(BackwardsCseq::Verdict);
    let lost = vec![(2, "INFO", "A1", "B1"), (3, "INFO", "A1", "B1")];
    t.set_losses(Lane { lost, learned: None, now: Some(now) }.vantage());
    t.note_sent_response(&response(487, "INVITE", 1, "A1", "B1"), 0);
    let v = t.judge_received(&request("INFO", 4, "A1", Some("B1")), 0, PEER).expect("refused");
    let skip = VerdictKind::CseqSkip { cseq: 4, last: 1 };
    let broke = Some(Box::new(VerdictKind::LossExplained { broke: Box::new(skip) }));
    let kind = VerdictKind::Crossed { by: Some(487), broke };
    assert_eq!((v.kind, v.explained), (kind, Some(Explanation::Explained)));
}

/// RFC 3261 §17.1.2.2, on a lane the table stamps: the UPDATE numbered 3
/// raised the remote CSeq at place 5, the one numbered 4 at 20, 40 s later.
/// The caller's PRACK numbered 2, a copy lost at place 0, comes after: the
/// first request above it arrived more than 64·T1 ago, so it is no re-send
/// of a request sent in time, and goes backwards unexplained. The same
/// PRACK before 64·T1 passed is explained.
#[test]
fn a_cseq_gone_backwards_behind_a_raise_older_than_64_t1_is_a_finding() {
    for (second_raise_us, explained) in [(40_000_000, false), (20_000_000, true)] {
        let now = Arc::new(AtomicU64::new(5));
        let mut t = stamping_uas(&[(2, "PRACK")], &now);
        let skip = t.judge_received(&request("UPDATE", 3, "A1", Some("B1")), 0, PEER);
        assert!(skip.is_some_and(|v| !v.kind.is_finding()), "the skip over the lost PRACK");
        now.store(20, Ordering::SeqCst);
        let update = request("UPDATE", 4, "A1", Some("B1"));
        assert_eq!(t.judge_received(&update, second_raise_us, PEER), None);
        now.store(30, Ordering::SeqCst);
        let prack = request("PRACK", 2, "A1", Some("B1"));
        let v = t.judge_received(&prack, second_raise_us, PEER).expect("back");
        let back = VerdictKind::CseqBackwards { cseq: 2, last: 4 };
        let want = match explained {
            true => VerdictKind::LossExplained { broke: Box::new(back) },
            false => back,
        };
        assert_eq!(v.kind, want, "second raise at {second_raise_us} µs");
    }
}
