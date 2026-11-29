use super::*;

/// Alice's FROBNICATE (CSeq 1), owed a 405 with Allow by Bob.
fn frobnicate() -> Ident {
    request(A, B, "FROBNICATE", 1, "z9hG4bK-n")
}

/// Bob's `status` final to `(method, cseq)`, carrying Allow when `allow`,
/// lost toward Alice.
fn lost_final(status: u16, (method, cseq): (&str, u32), allow: bool) -> Datagram {
    let ident = response(B, A, status, (method, cseq), "z9hG4bK-n");
    Datagram { marks: Marks { allow, ..Marks::default() }, ..taken(&ident, Fate::Lost, 2) }
}

/// §8.2.1: only the owed status, to the request's CSeq and method, carrying
/// the owed row, explains the requester's record missing it.
#[test]
fn only_the_owed_rejection_lost_explains_its_absence() {
    let owed = (405, Owed::Allow);
    let explained = facts(vec![lost_final(405, ("FROBNICATE", 1), true)]);
    assert_eq!(owed_final_lost(&explained, &frobnicate(), owed), Explanation::Explained);
    for (case, lost) in [
        ("another status", lost_final(500, ("FROBNICATE", 1), true)),
        ("another CSeq", lost_final(405, ("FROBNICATE", 2), true)),
        ("another method", lost_final(405, ("OPTIONS", 1), true)),
        ("without the owed row", lost_final(405, ("FROBNICATE", 1), false)),
        (
            "delivered",
            Datagram { fate: Fate::Delivered, ..lost_final(405, ("FROBNICATE", 1), true) },
        ),
    ] {
        assert_eq!(
            owed_final_lost(&facts(vec![lost]), &frobnicate(), owed),
            Explanation::NotExplained,
            "{case}"
        );
    }
    let unsupported = Datagram {
        marks: Marks { unsupported: true, ..Marks::default() },
        ..lost_final(420, ("FROBNICATE", 1), false)
    };
    let owed_420 = (420, Owed::Unsupported);
    assert_eq!(
        owed_final_lost(&facts(vec![unsupported]), &frobnicate(), owed_420),
        Explanation::Explained
    );
}

/// §12.2.2: a 481 to a request whose dialog ended at 10 is owed where the
/// first copy Bob took left after the end.
#[test]
fn a_481_is_explained_where_the_first_copy_taken_left_after_the_end() {
    let request = frobnicate();
    let copies = |later: Option<u64>| {
        let mut copies = vec![sent(&request, Fate::Lost, 1)];
        copies.extend(later.map(|at| sent(&request, Fate::Delivered, at)));
        facts(copies)
    };
    assert_eq!(
        owed_final_answered_481(&copies(Some(12)), &request, Some(10)),
        Explanation::Explained
    );
    assert_eq!(
        owed_final_answered_481(&copies(Some(8)), &request, Some(10)),
        Explanation::NotExplained
    );
    assert_eq!(owed_final_answered_481(&copies(None), &request, Some(10)), Explanation::CannotTell);
    assert_eq!(
        owed_final_answered_481(&copies(Some(12)), &request, None),
        Explanation::NotExplained,
        "no end before the 481"
    );
    assert_eq!(
        owed_final_answered_481(&LossFacts::default(), &request, Some(10)),
        Explanation::NotExplained,
        "no copy lost"
    );
}
