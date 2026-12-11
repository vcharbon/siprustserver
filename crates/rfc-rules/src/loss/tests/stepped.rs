use super::*;

/// Bob's session, as his descriptions name it.
const BOBS: &str = "bob 1 IN IP4 127.0.0.1";

/// Bob's UPDATE 6, taken at 20 after his description at 5 taken at 10.
fn now() -> Ident {
    request(B, A, "UPDATE", 6, "z9hG4bK-6")
}

/// The `o=` line of `session` at `version`.
fn origin(session: &str, version: u64) -> Origin {
    Origin { session: session.to_string(), version }
}

/// Bob's 200 to Alice's `method` 3, describing Bob's session at `version`
/// where `Some`.
fn answer_to(method: &str, version: Option<u64>) -> (Ident, Marks) {
    let ok = response(B, A, 200, (method, 3), "z9hG4bK-a3");
    (ok, Marks { origin: version.map(|v| origin(BOBS, v)), ..Marks::default() })
}

/// Bob's 200 to Alice's UPDATE 3, at `version` where `Some`.
fn answer(version: Option<u64>) -> (Ident, Marks) {
    answer_to("UPDATE", version)
}

/// A copy of `ident` marked `marks`, its taker's record stating it `fate` at
/// `at`.
fn copy((ident, marks): (Ident, Marks), fate: Fate, at: u64) -> Datagram {
    Datagram { marks, ..taken(&ident, fate, at) }
}

/// Whether `copies` explain Bob's step from `prior` at 10 to `version` at 20.
fn steps(copies: Vec<Datagram>, (prior, version): (u64, u64)) -> Explanation {
    stepped_over_lost_descriptions(&facts(copies), &now(), &origin(BOBS, version), (10, 20), prior)
}

/// RFC 3264 §8: Bob sent 5, 6, 7; his 200 at 6 was lost toward Alice between
/// the two she took, so 5 then 7 is his sequence.
#[test]
fn a_step_over_a_description_lost_toward_the_taker_is_explained() {
    let lost_six = copy(answer(Some(6)), Fate::Lost, 15);
    assert_eq!(steps(vec![lost_six.clone()], (5, 7)), Explanation::Explained);
    let taken_after = copy(answer(Some(6)), Fate::Delivered, 25);
    assert_eq!(
        steps(vec![lost_six.clone(), taken_after], (5, 7)),
        Explanation::Explained,
        "taken again after the step"
    );
    let lost_seven = copy(answer_to("INVITE", Some(7)), Fate::Lost, 16);
    assert_eq!(
        steps(vec![lost_six.clone(), lost_seven], (5, 8)),
        Explanation::Explained,
        "every skipped version lost"
    );
    assert_eq!(steps(vec![lost_six], (5, 8)), Explanation::NotExplained, "7 never lost");
}

/// Only a lost copy of a description of the version skipped, on the same
/// session, stepping it, from the sender toward the taker on the same dialog,
/// between the two, of a message first sent after the prior, explains it.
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
    let first_before =
        vec![copy(answer(Some(6)), Fate::Lost, 8), copy(answer(Some(6)), Fate::Lost, 15)];
    not(first_before, "first sent before the prior description");
    let taken_before =
        vec![copy(answer(Some(6)), Fate::Delivered, 8), copy(answer(Some(6)), Fate::Lost, 15)];
    not(taken_before, "first taken before the prior description");
    not(vec![copy(answer_to("OPTIONS", Some(6)), Fate::Lost, 15)], "a capability set");
    let (ok, _) = answer(None);
    let other = Marks { origin: Some(origin("mrf 77 IN IP4 127.0.0.1", 6)), ..Marks::default() };
    not(vec![copy((ok.clone(), other), Fate::Lost, 15)], "another session's description");
    let (_, marks) = answer(Some(6));
    let toward_bob = response(A, B, 200, ("UPDATE", 3), "z9hG4bK-a3");
    not(vec![copy((toward_bob, marks.clone()), Fate::Lost, 15)], "lost toward the sender");
    let fork = Ident { to_tag: Some("tb2".to_string()), ..ok };
    not(vec![copy((fork, marks), Fate::Lost, 15)], "lost on another dialog");
    let lost_six = copy(answer(Some(6)), Fate::Lost, 15);
    assert_eq!(steps(vec![lost_six], (5, 6)), Explanation::NotExplained, "no version skipped");
}

/// A failure final's description lists capabilities (RFC 3261 §21.4.26): it
/// steps no session, so its loss explains nothing.
#[test]
fn a_lost_failure_final_description_explains_no_step() {
    let refused = response(B, A, 488, ("UPDATE", 3), "z9hG4bK-a3");
    let marks = Marks { origin: Some(origin(BOBS, 6)), ..Marks::default() };
    let lost = copy((refused, marks), Fate::Lost, 15);
    assert_eq!(steps(vec![lost], (5, 7)), Explanation::NotExplained);
}
