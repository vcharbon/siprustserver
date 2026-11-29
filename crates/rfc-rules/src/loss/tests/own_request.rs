use super::*;

/// Alice's PRACK (CSeq 2), refused 500, overtaken by her INFO (CSeq 3) first
/// sent at 4, the PRACK's copies `prack` and the INFO's `info` as her record
/// states them.
fn out_of_order(prack: &[(Fate, u64)], info: &[(Fate, u64)]) -> Explanation {
    let request = request(A, B, "PRACK", 2, "z9hG4bK-p");
    let overtaker = super::request(A, B, "INFO", 3, "z9hG4bK-n");
    let mut copies: Vec<Datagram> = prack.iter().map(|&(f, at)| sent(&request, f, at)).collect();
    copies.extend(info.iter().map(|&(f, at)| sent(&overtaker, f, at)));
    refused_out_of_order(&facts(copies), &request, &[(overtaker, 4)])
}

/// §12.2.2: the 500 is owed where the taker took the higher CSeq first, and
/// only then.
#[test]
fn a_500_is_explained_where_loss_put_every_copy_behind_the_higher_cseq() {
    use Fate::{Delivered, Lost};
    let cases = [
        ("re-sent after the INFO", vec![(Lost, 1), (Delivered, 5)], vec![], Explanation::Explained),
        (
            "re-sent before the INFO",
            vec![(Lost, 1), (Delivered, 3)],
            vec![],
            Explanation::NotExplained,
        ),
        ("no copy taken in the record", vec![(Lost, 1)], vec![], Explanation::CannotTell),
        ("nothing lost", vec![], vec![], Explanation::NotExplained),
        (
            "the INFO's own copy lost, taken after the PRACK",
            vec![(Lost, 1), (Delivered, 5)],
            vec![(Lost, 4), (Delivered, 6)],
            Explanation::NotExplained,
        ),
        (
            "the INFO's own copy lost, taken before the PRACK",
            vec![(Lost, 1), (Delivered, 7)],
            vec![(Lost, 4), (Delivered, 6)],
            Explanation::Explained,
        ),
        (
            "every INFO copy lost",
            vec![(Lost, 1), (Delivered, 7)],
            vec![(Lost, 4), (Lost, 6)],
            Explanation::NotExplained,
        ),
        (
            "a hold is no loss",
            vec![(Fate::Held, 1), (Delivered, 5)],
            vec![],
            Explanation::NotExplained,
        ),
    ];
    for (case, prack, info, want) in cases {
        assert_eq!(out_of_order(&prack, &info), want, "{case}");
    }
}

/// With no higher CSeq sent before the refusal, a lost copy explains no 500.
#[test]
fn a_500_with_no_overtaker_is_not_explained() {
    let request = request(A, B, "PRACK", 2, "z9hG4bK-p");
    let lost = facts(vec![sent(&request, Fate::Lost, 1), sent(&request, Fate::Delivered, 5)]);
    assert_eq!(refused_out_of_order(&lost, &request, &[]), Explanation::NotExplained);
}

/// Any overtaker the taker took first explains the 500: the PRACK re-sent at
/// 8 behind an INFO every copy of which was lost and an UPDATE taken at 5.
#[test]
fn a_500_is_explained_by_any_overtaker_taken_first() {
    let prack = request(A, B, "PRACK", 2, "z9hG4bK-p");
    let info = request(A, B, "INFO", 3, "z9hG4bK-n");
    let update = request(A, B, "UPDATE", 4, "z9hG4bK-u");
    let copies = facts(vec![
        sent(&prack, Fate::Lost, 1),
        sent(&info, Fate::Lost, 3),
        sent(&prack, Fate::Delivered, 8),
        sent(&info, Fate::Lost, 9),
    ]);
    let both = [(info.clone(), 3), (update, 5)];
    assert_eq!(refused_out_of_order(&copies, &prack, &both), Explanation::Explained);
    let info_alone = [(info, 3)];
    assert_eq!(refused_out_of_order(&copies, &prack, &info_alone), Explanation::NotExplained);
}

/// §15.1.1: Alice's INFO (CSeq 3) sent at 10 and answered 481 at 20, and Bob's
/// BYE on the dialog lost toward her at `bye_lost_at`.
fn behind_a_lost_bye(bye: Ident, bye_lost_at: u64) -> Explanation {
    let info = request(A, B, "INFO", 3, "z9hG4bK-n");
    refused_on_an_ended_dialog(&facts(vec![taken(&bye, Fate::Lost, bye_lost_at)]), &info, (10, 20))
}

/// A BYE lost toward the side before its request left proves the dialog
/// ended; one lost while the request was out cannot tell; a later one, or a
/// BYE of another dialog or direction, explains nothing.
#[test]
fn a_481_is_explained_by_a_bye_lost_before_the_request_left() {
    let bye = || request(B, A, "BYE", 1, "z9hG4bK-b");
    assert_eq!(behind_a_lost_bye(bye(), 5), Explanation::Explained);
    assert_eq!(behind_a_lost_bye(bye(), 10), Explanation::Explained, "at the send");
    assert_eq!(behind_a_lost_bye(bye(), 15), Explanation::CannotTell);
    assert_eq!(behind_a_lost_bye(bye(), 25), Explanation::NotExplained, "after the 481");
    let other_dialog = Ident { to_tag: Some("tx".to_string()), ..bye() };
    assert_eq!(behind_a_lost_bye(other_dialog, 5), Explanation::NotExplained);
    let own_bye = request(A, B, "BYE", 4, "z9hG4bK-b");
    assert_eq!(behind_a_lost_bye(own_bye, 5), Explanation::NotExplained, "her own BYE");
    let info = request(A, B, "INFO", 3, "z9hG4bK-n");
    assert_eq!(
        refused_on_an_ended_dialog(&LossFacts::default(), &info, (10, 20)),
        Explanation::NotExplained,
        "nothing lost"
    );
}
