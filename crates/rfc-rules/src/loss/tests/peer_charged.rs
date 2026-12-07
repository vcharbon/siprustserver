use super::*;

/// Alice's request `method` `cseq` to Bob, lost on arrival at `at`.
fn lost_toward_bob(method: &str, cseq: u32, at: u64) -> Datagram {
    taken(&request(A, B, method, cseq, &format!("z9hG4bK-{cseq}")), Fate::Lost, at)
}

fn gap(lost: Vec<Datagram>, (prior, cseq): (u32, u32)) -> Explanation {
    cseq_gap(&facts(lost), (A, B), "c", (prior, cseq))
}

/// §12.2.1.1: a skip from 1 to 4 is explained where 2 and 3 were each lost
/// toward the taker as requests numbered on their own.
#[test]
fn a_cseq_gap_is_explained_where_every_number_in_it_was_lost() {
    let both = vec![lost_toward_bob("INFO", 2, 1), lost_toward_bob("INFO", 3, 2)];
    assert_eq!(gap(both, (1, 4)), Explanation::Explained);
    let unexplained = [
        ("one of two", vec![lost_toward_bob("INFO", 2, 1)]),
        ("two copies of one", vec![lost_toward_bob("INFO", 2, 1), lost_toward_bob("INFO", 2, 2)]),
        (
            "an ACK numbered inside",
            vec![lost_toward_bob("INFO", 2, 1), lost_toward_bob("ACK", 3, 2)],
        ),
        (
            "the taker's own requests",
            vec![
                taken(&request(B, A, "INFO", 2, "z9hG4bK-2"), Fate::Lost, 1),
                taken(&request(B, A, "INFO", 3, "z9hG4bK-3"), Fate::Lost, 2),
            ],
        ),
        (
            "delivered copies",
            vec![
                Datagram { fate: Fate::Delivered, ..lost_toward_bob("INFO", 2, 1) },
                lost_toward_bob("INFO", 3, 2),
            ],
        ),
    ];
    for (case, lost) in unexplained {
        assert_eq!(gap(lost, (1, 4)), Explanation::NotExplained, "{case}");
    }
    let other_call = Datagram {
        ident: Ident { call_id: "d".to_string(), ..lost_toward_bob("INFO", 2, 1).ident },
        ..lost_toward_bob("INFO", 2, 1)
    };
    assert_eq!(gap(vec![other_call], (1, 3)), Explanation::NotExplained, "another call");
    assert_eq!(gap(vec![], (1, 2)), Explanation::NotExplained, "no gap");
    assert_eq!(
        gap(vec![lost_toward_bob("INFO", 1, 1)], (2, 1)),
        Explanation::NotExplained,
        "backwards"
    );
}

/// §12.2.2: a CSeq below the dialog's is a re-send where a copy of its
/// transaction was lost before the higher CSeq arrived at 10.
#[test]
fn a_cseq_backwards_is_explained_by_a_copy_lost_before_the_higher_one_arrived() {
    let info = request(A, B, "INFO", 2, "z9hG4bK-2");
    let lost = |ident: &Ident, at| facts(vec![taken(ident, Fate::Lost, at)]);
    assert_eq!(cseq_backwards(&lost(&info, 5), &info, 10), Explanation::Explained);
    assert_eq!(
        cseq_backwards(&lost(&info, 12), &info, 10),
        Explanation::NotExplained,
        "lost after"
    );
    let other_branch = request(A, B, "INFO", 2, "z9hG4bK-x");
    assert_eq!(cseq_backwards(&lost(&other_branch, 5), &info, 10), Explanation::NotExplained);
    let other_call = Ident { call_id: "c2".to_string(), ..info.clone() };
    assert_eq!(
        cseq_backwards(&lost(&other_call, 5), &info, 10),
        Explanation::NotExplained,
        "another Call-ID"
    );
    let toward_alice = Ident { src: B.to_string(), dst: A.to_string(), ..info.clone() };
    assert_eq!(
        cseq_backwards(&lost(&toward_alice, 5), &info, 10),
        Explanation::NotExplained,
        "the other direction"
    );
    assert_eq!(cseq_backwards(&LossFacts::default(), &info, 10), Explanation::NotExplained);
}

/// §15.1.1: Alice's INFO taken by Bob on a dialog a BYE ended; her record
/// states its copies `copies`.
fn on_ended_dialog(copies: &[(Fate, u64)], end: DialogEnd) -> Explanation {
    let info = request(A, B, "INFO", 3, "z9hG4bK-n");
    let copies = copies.iter().map(|&(fate, at)| sent(&info, fate, at)).collect();
    request_on_an_ended_dialog(&facts(copies), &info, end)
}

/// A request whose first copy was lost and left before its sender knew of
/// the end is a re-send; read at the taker, one lost after the end cannot
/// tell; a delivered first copy is never explained.
#[test]
fn a_request_on_an_ended_dialog_is_explained_by_a_first_copy_lost_in_time() {
    use Fate::{Delivered, Lost};
    let lost_first = [(Lost, 5), (Delivered, 15)];
    assert_eq!(on_ended_dialog(&lost_first, DialogEnd::AtSender(10)), Explanation::Explained);
    assert_eq!(on_ended_dialog(&lost_first, DialogEnd::AtSender(4)), Explanation::NotExplained);
    assert_eq!(on_ended_dialog(&lost_first, DialogEnd::AtTaker(10)), Explanation::Explained);
    assert_eq!(on_ended_dialog(&lost_first, DialogEnd::AtTaker(4)), Explanation::CannotTell);
    let delivered_first = [(Delivered, 5), (Lost, 15)];
    assert_eq!(
        on_ended_dialog(&delivered_first, DialogEnd::AtTaker(20)),
        Explanation::NotExplained
    );
    assert_eq!(on_ended_dialog(&[], DialogEnd::AtTaker(20)), Explanation::NotExplained);
}

/// A BYE's end, as Bob reads it: Alice's BYE stands at its first copy, lost
/// or not, the copy Bob met at 9 where his record states none; Bob's own at
/// the first copy that reached Alice, at 9 where none did or none is stated.
#[test]
fn a_byes_end_stands_at_its_first_copy_or_at_its_first_delivered_one() {
    use Fate::{Delivered, Lost};
    let alices = request(A, B, "BYE", 2, "z9hG4bK-a");
    let first_lost = facts(vec![taken(&alices, Lost, 3), taken(&alices, Delivered, 6)]);
    assert_eq!(DialogEnd::of_bye(&first_lost, &alices, true, 9), DialogEnd::AtSender(3));
    let none = LossFacts::default();
    assert_eq!(DialogEnd::of_bye(&none, &alices, true, 9), DialogEnd::AtSender(9));
    let bobs = request(B, A, "BYE", 1, "z9hG4bK-b");
    let first_lost = facts(vec![sent(&bobs, Lost, 3), sent(&bobs, Delivered, 6)]);
    assert_eq!(DialogEnd::of_bye(&first_lost, &bobs, false, 3), DialogEnd::AtTaker(6));
    let all_lost = facts(vec![sent(&bobs, Lost, 3)]);
    assert_eq!(DialogEnd::of_bye(&all_lost, &bobs, false, 9), DialogEnd::AtTaker(9));
    assert_eq!(DialogEnd::of_bye(&none, &bobs, false, 9), DialogEnd::AtTaker(9));
}

/// RFC 6026: Alice's re-INVITE taken at 3 over her INVITE (CSeq 1) accepted
/// in Bob's record is explained only by her ACK to it lost before 3.
#[test]
fn a_re_invite_over_an_accepted_invite_is_explained_by_its_lost_ack() {
    let prior = request(A, B, "INVITE", 1, "z9hG4bK-i");
    let with = |lost: Datagram| facts(vec![lost]);
    let ack = |cseq, at| lost_toward_bob("ACK", cseq, at);
    assert_eq!(re_invite_over_a_lost_ack(&with(ack(1, 2)), &prior, 3), Explanation::Explained);
    assert_eq!(re_invite_over_a_lost_ack(&with(ack(1, 4)), &prior, 3), Explanation::NotExplained);
    assert_eq!(re_invite_over_a_lost_ack(&with(ack(2, 2)), &prior, 3), Explanation::NotExplained);
    let other_drop = lost_toward_bob("INFO", 2, 2);
    assert_eq!(re_invite_over_a_lost_ack(&with(other_drop), &prior, 3), Explanation::NotExplained);
}

/// §17.2.1: a final's To tag first shown by a provisional above 100 lost
/// toward the taker.
#[test]
fn a_final_tag_is_explained_by_a_lost_provisional_that_showed_it() {
    let explain = |status: u16, to_tag: &str, (src, dst): (&str, &str)| {
        let provisional = Ident {
            to_tag: Some(to_tag.to_string()),
            ..response(src, dst, status, ("INVITE", 1), "z9hG4bK-i")
        };
        let lost = facts(vec![taken(&provisional, Fate::Lost, 1)]);
        final_tag_of_a_lost_provisional(&lost, (B, A), "c", "tb")
    };
    assert_eq!(explain(180, "tb", (B, A)), Explanation::Explained);
    assert_eq!(explain(100, "tb", (B, A)), Explanation::NotExplained, "a 100");
    assert_eq!(explain(180, "tx", (B, A)), Explanation::NotExplained, "another tag");
    assert_eq!(explain(180, "tb", (A, B)), Explanation::NotExplained, "the taker's own");
}

/// RFC 3262 §3: a reliable provisional first held after the final is a
/// retransmission where a copy of its RSeq on its early dialog was lost
/// toward the taker.
#[test]
fn a_reliable_provisional_after_the_final_is_explained_by_a_lost_copy_of_its_rseq() {
    let stray =
        Ident { to_tag: Some("tb".to_string()), ..response(B, A, 180, ("INVITE", 1), "z9hG4bK-i") };
    let explain = |copy: Ident, rseq: u64, at_rseq: u64| {
        let mut lost = taken(&copy, Fate::Lost, 1);
        lost.marks.rseq = Some(at_rseq);
        reliable_1xx_retransmitted_over_a_loss(&facts(vec![lost]), &stray, rseq)
    };
    assert_eq!(explain(stray.clone(), 7, 7), Explanation::Explained);
    assert_eq!(explain(stray.clone(), 7, 6), Explanation::NotExplained, "another RSeq");
    let other_dialog = Ident { to_tag: Some("tx".to_string()), ..stray.clone() };
    assert_eq!(explain(other_dialog, 7, 7), Explanation::NotExplained, "another early dialog");
    let toward_emitter = Ident { src: stray.dst.clone(), dst: stray.src.clone(), ..stray.clone() };
    assert_eq!(explain(toward_emitter, 7, 7), Explanation::NotExplained, "the other way");
}
