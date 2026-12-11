use super::*;

/// Bob's UPDATE 6 at `sess-version` 7, taken at 20 after his description at
/// 5 taken at 10.
fn now() -> Ident {
    request(B, A, "UPDATE", 6, "z9hG4bK-6")
}

/// Bob's 200 to Alice's UPDATE 3, at `sess-version` `version` where `Some`.
fn answer(version: Option<u64>) -> (Ident, Marks) {
    let ok = response(B, A, 200, ("UPDATE", 3), "z9hG4bK-a3");
    (ok, Marks { sess_version: version, ..Marks::default() })
}

/// A copy of `ident` marked `marks`, its taker's record stating it `fate` at
/// `at`.
fn copy((ident, marks): (Ident, Marks), fate: Fate, at: u64) -> Datagram {
    Datagram { marks, ..taken(&ident, fate, at) }
}

/// Whether `copies` explain the step from `versions.0` at 10 to `versions.1`
/// at 20.
fn steps(copies: Vec<Datagram>, versions: (u64, u64)) -> Explanation {
    stepped_over_lost_descriptions(&facts(copies), &now(), (10, 20), versions)
}

/// RFC 3264 §8: Bob sent 5, 6, 7; his 200 at 6 was lost toward Alice between
/// the two she took, so 5 then 7 is his sequence.
#[test]
fn a_step_over_a_description_lost_toward_the_taker_is_explained() {
    let lost_six = copy(answer(Some(6)), Fate::Lost, 15);
    assert_eq!(steps(vec![lost_six.clone()], (5, 7)), Explanation::Explained);
    let lost_seven = copy(answer(Some(7)), Fate::Lost, 16);
    assert_eq!(
        steps(vec![lost_six.clone(), lost_seven], (5, 8)),
        Explanation::Explained,
        "every skipped version lost"
    );
    assert_eq!(steps(vec![lost_six], (5, 8)), Explanation::NotExplained, "7 never lost");
}

/// Only a lost copy of a description of the version skipped, from the
/// sender toward the taker on the same dialog, between the two, explains it.
#[test]
fn a_step_over_any_other_loss_is_not_explained() {
    let not = |copies: Vec<Datagram>, why: &str| {
        assert_eq!(steps(copies, (5, 7)), Explanation::NotExplained, "{why}");
    };
    not(vec![copy(answer(None), Fate::Lost, 15)], "a lost message carrying no description");
    not(vec![copy(answer(Some(5)), Fate::Lost, 15)], "a lost copy of the prior description");
    not(vec![copy(answer(Some(6)), Fate::Delivered, 15)], "a copy taken");
    not(vec![copy(answer(Some(6)), Fate::Lost, 9)], "lost before the prior description");
    not(vec![copy(answer(Some(6)), Fate::Lost, 21)], "lost after the stepping description");
    let (ok, marks) = answer(Some(6));
    let toward_bob = response(A, B, 200, ("UPDATE", 3), "z9hG4bK-a3");
    not(vec![copy((toward_bob, marks.clone()), Fate::Lost, 15)], "lost toward the sender");
    let fork = Ident { to_tag: Some("tb2".to_string()), ..ok };
    not(vec![copy((fork, marks), Fate::Lost, 15)], "lost on another dialog");
    let lost_six = copy(answer(Some(6)), Fate::Lost, 15);
    assert_eq!(steps(vec![lost_six], (5, 6)), Explanation::NotExplained, "no version skipped");
}
