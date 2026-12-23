//! The To-tag of a request sent outside any dialog.

use super::*;

/// The rule's findings on `msgs` in an observation that is `closed` or open.
fn judged(msgs: &[Msg], closed: bool) -> Vec<Finding> {
    let mut o = obs(msgs);
    o.closed = closed;
    NoToTagOnInitialRequest.eval(&WireView { msgs, obs: &o })
}

/// `from`'s `method` to `to` at `at_us`, From tag `ft`, To tag `tt`.
fn sent(at_us: u64, from: &str, to: &str, method: &str, ft: &str, tt: Option<&str>) -> Msg {
    let branch = format!("z9hG4bK-{at_us}");
    req(at_us, from, to, method, "sip:bob@h", at_us as u32, &branch, "sip:alice@h", ft, tt, 1)
}

/// `B`'s `status` to the INVITE `A` sent at 1 000, under To tag `tt`.
fn answer(at_us: u64, status: u16, tt: &str) -> Msg {
    resp(at_us, B, A, status, 1_000, "INVITE", "z9hG4bK-1000", "at", Some(tt), 1)
}

/// The decision on the last message of `msgs`, `None` where it is no occasion.
fn last(msgs: &[Msg], closed: bool) -> Option<Decision> {
    judged(msgs, closed).into_iter().find(|f| f.anchor + 1 == msgs.len()).map(|f| f.decision)
}

fn violated(d: &Option<Decision>) -> bool {
    matches!(d, Some(Decision::Violated(_)))
}

fn undecidable(d: &Option<Decision>) -> bool {
    matches!(d, Some(Decision::Undecidable(_)))
}

#[test]
fn an_initial_request_without_a_to_tag_is_compliant() {
    let f = charged(run(&NoToTagOnInitialRequest, &opened()), A);
    assert_eq!(f.len(), 1, "the INVITE alone opens one: {f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

#[test]
fn an_initial_request_carrying_a_to_tag_is_violated() {
    let msgs = vec![req(
        1_000,
        A,
        B,
        "REFER",
        "sip:bob@h",
        1,
        "z9hG4bK-r",
        "sip:alice@h",
        "at",
        Some("bogus"),
        1,
    )];
    let f = charged(run(&NoToTagOnInitialRequest, &msgs), A);
    let Decision::Violated(Evidence::ForbiddenHeaderPresent { on, header, value, .. }) =
        &f[0].decision
    else {
        panic!("initial-to-tag evidence: {:?}", f[0].decision)
    };
    assert_eq!((on.as_str(), header.as_str(), value.as_str()), ("REFER", "To;tag", "bogus"));
}

/// A UAS may send on the dialog before its answer is in view: the INVITE it
/// took named the tag.
#[test]
fn a_request_to_the_caller_whose_invite_it_took_is_no_occasion() {
    let msgs = vec![
        req(1_000, A, B, "INVITE", "sip:bob@h", 1, "z9hG4bK-i", "sip:alice@h", "at", None, 1),
        req(2_000, B, A, "NOTIFY", "sip:alice@h", 1, "z9hG4bK-n", "sip:bob@h", "bt", Some("at"), 1),
    ];
    let f = charged(run(&NoToTagOnInitialRequest, &msgs), B);
    assert!(f.is_empty(), "B had already taken the INVITE: {f:?}");
}

/// An intrinsically in-dialog verb is no occasion at any point — a lone BYE
/// that opens a view is the dialog rules' business, not this one's.
#[test]
fn an_in_dialog_verb_is_no_occasion() {
    let msgs = vec![req(
        1_000,
        A,
        B,
        "BYE",
        "sip:bob@h",
        2,
        "z9hG4bK-b",
        "sip:alice@h",
        "at",
        Some("bt"),
        1,
    )];
    assert!(run(&NoToTagOnInitialRequest, &msgs).is_empty());
}

/// A later request is judged as the first is: under a tag pair nobody stated on
/// the Call-ID it names no dialog, whatever crossed before it.
#[test]
fn a_later_request_naming_a_dialog_nobody_stated_is_violated() {
    let msgs = vec![
        sent(1_000, A, B, "INVITE", "at", None),
        answer(2_000, 200, "bt"),
        sent(3_000, A, B, "OPTIONS", "at2", Some("bogus")),
    ];
    for closed in [false, true] {
        let d = last(&msgs, closed);
        assert!(violated(&d), "closed={closed}: {d:?}");
    }
}

/// A charged request states no dialog: the next one under its tag pair is
/// charged too.
#[test]
fn a_charged_request_names_no_dialog_for_the_next() {
    let msgs = vec![
        sent(1_000, A, B, "INVITE", "at", None),
        sent(3_000, A, B, "OPTIONS", "at2", Some("bogus")),
        sent(4_000, A, B, "OPTIONS", "at2", Some("bogus")),
    ];
    let f = judged(&msgs, true);
    assert_eq!(f.iter().filter(|f| f.violated()).count(), 2, "{f:?}");
}

/// A provisional and a 2xx state the dialog to both ends; so does one that has
/// since ended: a request on it is the ended-dialog rules' business.
#[test]
fn a_request_on_a_dialog_its_sender_saw_is_no_occasion() {
    let opened = [sent(1_000, A, B, "INVITE", "at", None), answer(2_000, 183, "bt")];
    let ended = [
        sent(1_000, A, B, "INVITE", "at", None),
        answer(2_000, 200, "bt"),
        sent(3_000, A, B, "BYE", "at", Some("bt")),
    ];
    for before in [&opened[..], &ended[..]] {
        for next in [
            sent(6_000, A, B, "INVITE", "at", Some("bt")),
            sent(6_000, B, A, "INVITE", "bt", Some("at")),
        ] {
            let msgs = [before, &[next]].concat();
            let d = last(&msgs, true);
            assert!(d.is_none(), "{d:?}");
        }
    }
}

/// A non-2xx final creates no dialog (§12.1), and a 200 to OPTIONS none
/// (§11.2): the tag either carries names nothing a request may go on.
#[test]
fn a_request_on_the_tag_of_an_answer_that_creates_no_dialog_is_violated() {
    let rejected = vec![
        sent(1_000, A, B, "INVITE", "at", None),
        answer(2_000, 486, "bt"),
        sent(6_000, A, B, "INVITE", "at", Some("bt")),
    ];
    let probed = vec![
        sent(1_000, A, B, "OPTIONS", "at", None),
        resp(2_000, B, A, 200, 1_000, "OPTIONS", "z9hG4bK-1000", "at", Some("bt"), 1),
        sent(6_000, A, B, "INVITE", "at", Some("bt")),
    ];
    for msgs in [rejected, probed] {
        let d = last(&msgs, true);
        assert!(violated(&d), "{d:?}");
    }
}

/// A Call-ID used again opens a new occasion: with no To tag it is compliant,
/// under a tag nobody stated it is violated.
#[test]
fn a_reused_call_id_opens_a_new_occasion() {
    let ended = [
        sent(1_000, A, B, "INVITE", "at", None),
        answer(2_000, 200, "bt"),
        sent(3_000, A, B, "BYE", "at", Some("bt")),
    ];
    let again = |to_tag| [&ended[..], &[sent(9_000, A, B, "INVITE", "at2", to_tag)]].concat();
    assert!(matches!(last(&again(None), true), Some(Decision::Compliant)));
    let d = last(&again(Some("bt")), true);
    assert!(violated(&d), "the ended dialog's tag is not the new one's: {d:?}");
}

/// An open view whose first message on the Call-ID is already To-tagged may
/// have joined the call after its dialog was stated; the closed one holds
/// every call from its start.
#[test]
fn a_to_tag_in_a_view_that_may_have_joined_mid_call_is_undecidable() {
    let msgs = vec![sent(5_000, A, B, "INVITE", "at", Some("bt"))];
    assert!(undecidable(&last(&msgs, false)), "{:?}", last(&msgs, false));
    assert!(violated(&last(&msgs, true)), "{:?}", last(&msgs, true));
}

/// `C` names the dialog `A` and `B` stated to each other: it is real, and what
/// told `C` of it is not in view.
/// The view lacks the response that named the dialog to the sender: its own ACK
/// is the only word of it.
#[test]
fn a_to_tag_its_sender_alone_stated_elsewhere_is_undecidable() {
    let msgs = [
        sent(1_000, A, B, "INVITE", "at", None),
        sent(2_000, A, B, "ACK", "at", Some("bt")),
        sent(3_000, A, B, "INVITE", "at", Some("bt")),
    ];
    assert!(undecidable(&last(&msgs, false)));
}

#[test]
fn a_dialog_stated_only_between_others_is_undecidable() {
    const C: &str = "10.0.0.3:5060";
    let msgs = vec![
        sent(1_000, A, B, "INVITE", "at", None),
        answer(2_000, 200, "bt"),
        sent(6_000, C, B, "INVITE", "at", Some("bt")),
    ];
    for closed in [false, true] {
        let d = last(&msgs, closed);
        assert!(undecidable(&d), "closed={closed}: {d:?}");
    }
}

/// A request under two Vias was written upstream of its sender.
#[test]
fn a_forwarded_request_is_undecidable() {
    let branch = "z9hG4bK-f";
    let to = Some("bogus");
    let msgs = vec![
        sent(1_000, A, B, "INVITE", "at", None),
        req(3_000, A, B, "OPTIONS", "sip:bob@h", 2, branch, "sip:alice@h", "at2", to, 2),
    ];
    let d = last(&msgs, true);
    assert!(undecidable(&d), "{d:?}");
}
