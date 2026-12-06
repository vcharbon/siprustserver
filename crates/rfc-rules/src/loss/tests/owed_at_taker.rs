use super::*;

/// Bob's dialog-creating 2xx to Alice's INVITE (CSeq 1).
fn ok() -> Ident {
    response(B, A, 200, ("INVITE", 1), "z9hG4bK-i")
}

/// §13.2.2.4: a missing ACK is explained by the ACK lost toward the UAS, or
/// by every copy of the 2xx lost toward the UAC, and by nothing else.
#[test]
fn a_missing_ack_is_explained_by_its_loss_or_the_2xx_s() {
    let ack = |cseq: u32| taken(&request(A, B, "ACK", cseq, "z9hG4bK-a"), Fate::Lost, 2);
    let ok_copies = |fates: &[Fate]| -> Vec<Datagram> {
        fates.iter().enumerate().map(|(at, &fate)| sent(&ok(), fate, at as u64)).collect()
    };
    assert_eq!(ack_missing(&facts(vec![ack(1)]), &ok()), Explanation::Explained);
    assert_eq!(
        ack_missing(&facts(ok_copies(&[Fate::Lost, Fate::Lost])), &ok()),
        Explanation::Explained
    );
    let unexplained = [
        ("nothing lost", vec![]),
        ("an ACK of another CSeq", vec![ack(2)]),
        ("one 2xx copy taken", ok_copies(&[Fate::Lost, Fate::Delivered])),
        ("a 2xx copy held", ok_copies(&[Fate::Lost, Fate::Held])),
        ("another drop", vec![taken(&request(A, B, "INFO", 2, "z9hG4bK-n"), Fate::Lost, 2)]),
    ];
    for (case, lost) in unexplained {
        assert_eq!(ack_missing(&facts(lost), &ok()), Explanation::NotExplained, "{case}");
    }
}

/// §13.2.2.4: the UAC's first ACK answers the copies of the 2xx it took
/// before it, a held ACK included; each copy taken after it, after the UAC's
/// own BYE too, owes one more.
#[test]
fn each_copy_of_the_2xx_taken_after_the_ack_owes_another() {
    let ack = |at: u64| taken(&request(A, B, "ACK", 1, "z9hG4bK-a"), Fate::Lost, at);
    let at_alice = |places: &[u64]| -> Vec<Datagram> {
        places.iter().map(|&at| taken(&ok(), Fate::Delivered, at)).collect()
    };
    let explain = |lost: Vec<Datagram>, repeated| ack_missing(&facts_with(lost, repeated), &ok());
    assert_eq!(explain(vec![ack(2)], at_alice(&[1, 3])), Explanation::NotExplained, "one after");
    assert_eq!(explain(vec![ack(2), ack(4)], at_alice(&[1, 3])), Explanation::Explained);
    assert_eq!(explain(vec![ack(4)], at_alice(&[1, 3])), Explanation::Explained, "ACK held");
    let sent_by_bob = |fates: &[Fate]| -> Vec<Datagram> {
        fates.iter().enumerate().map(|(at, &fate)| sent(&ok(), fate, 10 + at as u64)).collect()
    };
    let one_lost_two_taken =
        [sent_by_bob(&[Fate::Delivered, Fate::Lost, Fate::Delivered]), vec![ack(11)]];
    assert_eq!(
        ack_missing(&facts(one_lost_two_taken.concat()), &ok()),
        Explanation::NotExplained,
        "a 2xx copy lost, two taken, one ACK lost"
    );
}

/// RFC 3262 §4: a missing PRACK is explained by a PRACK naming the
/// provisional lost toward the UAS, or by every copy of the provisional lost.
/// The provisional's copies are those of its RSeq (§3): another reliable
/// provisional the UAC took leaves this one untaken.
#[test]
fn a_missing_prack_is_explained_by_its_loss_or_the_provisional_s() {
    let provisional = response(B, A, 183, ("INVITE", 1), "z9hG4bK-i");
    let prack = |rack: (u64, u32)| Datagram {
        marks: Marks { rack: Some(rack), ..Marks::default() },
        ..taken(&request(A, B, "PRACK", 2, "z9hG4bK-p"), Fate::Lost, 2)
    };
    let copy = |rseq: u64, fate: Fate, at: u64| Datagram {
        marks: Marks { rseq: Some(rseq), ..Marks::default() },
        ..sent(&provisional, fate, at)
    };
    let explain = |lost: Vec<Datagram>| prack_missing(&facts(lost), &provisional, 1);
    assert_eq!(explain(vec![prack((1, 1))]), Explanation::Explained);
    assert_eq!(explain(vec![copy(1, Fate::Lost, 1)]), Explanation::Explained);
    assert_eq!(explain(vec![prack((2, 1))]), Explanation::NotExplained, "another RSeq");
    assert_eq!(explain(vec![prack((1, 5))]), Explanation::NotExplained, "another INVITE");
    let one_taken = vec![copy(1, Fate::Lost, 1), copy(1, Fate::Delivered, 3)];
    assert_eq!(explain(one_taken), Explanation::NotExplained, "a copy taken");
    let another_taken = vec![copy(2, Fate::Delivered, 0), copy(1, Fate::Lost, 1)];
    assert_eq!(explain(another_taken), Explanation::Explained, "another provisional taken");
    assert_eq!(explain(vec![]), Explanation::NotExplained);
}
