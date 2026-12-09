use super::*;

/// §17.2.1: Bob's 200 to Alice's UPDATE 3, its first copy lost at 5, taken
/// again at 12 behind an offer of his taken at 10, stands where it first left.
#[test]
fn a_message_sent_again_over_a_loss_stands_where_its_first_copy_left() {
    let ok = response(B, A, 200, ("UPDATE", 3), "z9hG4bK-3");
    let lost = |ident: &Ident, at| facts(vec![taken(ident, Fate::Lost, at)]);
    assert_eq!(sent_before_over_a_loss(&lost(&ok, 5), &ok, 10), Explanation::Explained);
    assert_eq!(
        sent_before_over_a_loss(&lost(&ok, 11), &ok, 10),
        Explanation::NotExplained,
        "lost after the later message"
    );
    let other = response(B, A, 200, ("UPDATE", 4), "z9hG4bK-4");
    assert_eq!(sent_before_over_a_loss(&lost(&other, 5), &ok, 10), Explanation::NotExplained);
    let delivered = facts(vec![taken(&ok, Fate::Delivered, 5)]);
    assert_eq!(sent_before_over_a_loss(&delivered, &ok, 10), Explanation::NotExplained);
    let toward_bob = response(A, B, 200, ("UPDATE", 3), "z9hG4bK-3");
    assert_eq!(sent_before_over_a_loss(&lost(&toward_bob, 5), &ok, 10), Explanation::NotExplained);
}
