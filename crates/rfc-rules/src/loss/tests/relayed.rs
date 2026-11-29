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
