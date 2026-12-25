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
    let bare_501 = lost_final(501, ("FROBNICATE", 1), false);
    assert_eq!(
        owed_final_lost(&facts(vec![bare_501]), &frobnicate(), (501, Owed::Nothing)),
        Explanation::Explained,
        "a 501 owes no row"
    );
}

/// §17.2.2: a copy of the request Bob took after the rejection's first copy
/// owes the rejection again; one taken before it, the transaction absorbs.
#[test]
fn each_copy_taken_after_the_rejection_owes_one_more() {
    let owed = (405, Owed::Allow);
    let rejection = |at: u64| Datagram { at, ..lost_final(405, ("FROBNICATE", 1), true) };
    let copies = |places: &[u64]| -> Vec<Datagram> {
        places.iter().map(|&at| taken(&frobnicate(), Fate::Delivered, at)).collect()
    };
    let explain = |lost: Vec<Datagram>, places: &[u64]| {
        owed_final_lost(&facts_with(lost, copies(places)), &frobnicate(), owed)
    };
    assert_eq!(explain(vec![rejection(2)], &[1, 1]), Explanation::Explained, "absorbed");
    assert_eq!(explain(vec![rejection(2)], &[1, 3]), Explanation::NotExplained, "not re-sent");
    assert_eq!(explain(vec![rejection(2), rejection(4)], &[1, 3]), Explanation::Explained);
}

/// Alice's BYE (CSeq 2) on the request's dialog.
fn bye() -> Ident {
    request(A, B, "BYE", 2, "z9hG4bK-b")
}

/// §12.2.2: a 481 to a request whose dialog ended where its BYE, seen at 10
/// in Alice's view and none of its copies lost, was taken, is owed where the
/// first copy Bob took left after the end.
#[test]
fn a_481_is_explained_where_the_first_copy_taken_left_after_the_end() {
    let request = frobnicate();
    let ended_by = (bye(), 10);
    let copies = |later: Option<u64>| {
        let mut copies = vec![sent(&request, Fate::Lost, 1)];
        copies.extend(later.map(|at| sent(&request, Fate::Delivered, at)));
        facts(copies)
    };
    let explain = |facts: &LossFacts, ended_by| owed_final_answered_481(facts, &request, ended_by);
    assert_eq!(explain(&copies(Some(12)), Some(&ended_by)), Explanation::Explained);
    assert_eq!(explain(&copies(Some(8)), Some(&ended_by)), Explanation::NotExplained);
    assert_eq!(explain(&copies(None), Some(&ended_by)), Explanation::CannotTell);
    assert_eq!(
        explain(&copies(Some(12)), None),
        Explanation::NotExplained,
        "no end before the 481"
    );
    assert_eq!(
        explain(&LossFacts::default(), Some(&ended_by)),
        Explanation::NotExplained,
        "no copy lost"
    );
}

/// §12.2.2: a BYE's copy lost ends nothing. The dialog ends where Bob took
/// the BYE's first copy; with every BYE copy lost the record misses the one
/// its 2xx answers.
#[test]
fn a_481_dates_the_end_from_the_bye_s_first_copy_taken() {
    let request = frobnicate();
    let ended_by = (bye(), 10);
    let explain = |bye_copies: &[(Fate, u64)]| {
        let mut copies = vec![sent(&request, Fate::Lost, 1), sent(&request, Fate::Delivered, 15)];
        copies.extend(bye_copies.iter().map(|&(fate, at)| sent(&bye(), fate, at)));
        owed_final_answered_481(&facts(copies), &request, Some(&ended_by))
    };
    use Fate::{Delivered, Lost};
    assert_eq!(explain(&[(Lost, 10), (Delivered, 12)]), Explanation::Explained);
    assert_eq!(explain(&[(Lost, 10), (Delivered, 20)]), Explanation::NotExplained);
    assert_eq!(explain(&[(Lost, 10), (Lost, 20)]), Explanation::CannotTell);
}
