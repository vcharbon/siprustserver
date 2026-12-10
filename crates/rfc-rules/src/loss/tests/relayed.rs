use super::*;

/// A relayed refusal explains a failure only where the request left before
/// the refusal and failed after it, and only as far as the refusal itself is
/// explained.
#[test]
fn a_relayed_refusal_explains_a_failure_it_could_have_caused() {
    use Explanation::{CannotTell, Explained, NotExplained};
    assert_eq!(relayed_refusal(Explained, 10, (5, 15)), Explained);
    assert_eq!(relayed_refusal(CannotTell, 10, (5, 15)), CannotTell);
    assert_eq!(relayed_refusal(NotExplained, 10, (5, 15)), NotExplained);
    assert_eq!(relayed_refusal(Explained, 10, (12, 15)), NotExplained, "the request left after");
    assert_eq!(relayed_refusal(Explained, 10, (5, 8)), NotExplained, "it failed before");
}

/// RFC 3264 §5-6, RFC 7092 §3: the other leg's plan, answered by B to the relay
/// A, no longer binds where A's BYE on B's dialog was lost toward B before the
/// plans were compared; a BYE lost after leaves the leg live then.
#[test]
fn a_diverged_plan_is_explained_by_the_relays_lost_bye_on_the_other_leg() {
    let answer = response(B, A, 200, ("INVITE", 1), "z9hG4bK-i");
    let explain = |lost: Ident| {
        other_leg_released_over_a_loss(&facts(vec![taken(&lost, Fate::Lost, 1)]), &answer, 2)
    };
    assert_eq!(explain(request(A, B, "BYE", 2, "z9hG4bK-b")), Explanation::Explained);
    assert_eq!(
        explain(request(A, B, "INFO", 2, "z9hG4bK-n")),
        Explanation::NotExplained,
        "another request"
    );
    assert_eq!(
        explain(request(B, A, "BYE", 2, "z9hG4bK-b")),
        Explanation::NotExplained,
        "the leg's own BYE"
    );
    let other_call = Ident { call_id: "other".to_string(), ..request(A, B, "BYE", 2, "z9hG4bK-b") };
    assert_eq!(explain(other_call), Explanation::NotExplained, "another call");
    let other_fork =
        Ident { to_tag: Some("tb2".to_string()), ..request(A, B, "BYE", 2, "z9hG4bK-b") };
    assert_eq!(explain(other_fork), Explanation::NotExplained, "another fork's dialog");
    let bye = request(A, B, "BYE", 2, "z9hG4bK-b");
    let after =
        other_leg_released_over_a_loss(&facts(vec![taken(&bye, Fate::Lost, 3)]), &answer, 2);
    assert_eq!(after, Explanation::NotExplained, "a BYE lost after the plans were compared");
}
