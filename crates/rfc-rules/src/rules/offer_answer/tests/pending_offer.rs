//! An offer made while an earlier one of its dialog awaits its answer
//! (RFC 3264 §4): which rounds are pending, and what closes one.

use super::*;
use crate::rules::T1_64_US;
use crate::verdict::OfferWhilePending;

#[test]
fn a_serialised_offer_round_is_clean() {
    let out = run(&NoNewOfferWhileOfferPending, &one_round(OFFER_1AUDIO, ANSWER_1AUDIO));
    assert_eq!(out.len(), 1, "one occasion per offer sent: {out:?}");
    assert_eq!(out[0].emitter, ALICE, "the offerer is charged");
    assert!(matches!(out[0].decision, Decision::Compliant));
}

#[test]
fn a_second_offer_over_an_unanswered_one_is_flagged() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(OFFER_1AUDIO)),
        req(2, ALICE, BOB, "INVITE", 2, None, Some(OFFER_1AUDIO)),
    ];
    let f = violations(&NoNewOfferWhileOfferPending, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (1, ALICE));
    let Decision::Violated(Evidence::OfferWhilePending(OfferWhilePending {
        pending_offer_msg,
        pending_offer_cseq,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!((*pending_offer_msg, *pending_offer_cseq), (0, 1));
}

/// An offer the agent took and has not answered blocks its own (RFC 3311
/// §5.1: it "has generated answers for any offers it received"); once it
/// refused that offer, nothing does.
#[test]
fn an_offer_sent_over_one_taken_unanswered_is_flagged_until_refused() {
    let crossing = vec![
        req(1, BOB, ALICE, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        req(1_001, ALICE, BOB, "INVITE", 1, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    let f = violations_at(&NoNewOfferWhileOfferPending, &crossing, ALICE);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (1, ALICE));
    let refused = vec![
        req(1, BOB, ALICE, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        resp(2, ALICE, BOB, 491, 7, "INVITE", None),
        req(3, ALICE, BOB, "INVITE", 1, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    assert!(violations_at(&NoNewOfferWhileOfferPending, &refused, ALICE).is_empty());
}

/// An offer reaching the socket as the agent's own leaves may be unread there:
/// the two crossed, and nothing is charged.
#[test]
fn an_offer_taken_as_the_senders_own_leaves_is_undecided() {
    let crossing = vec![
        req(1, BOB, ALICE, "UPDATE", 7, Some("bt"), Some(AUDIO_OFFER)),
        req(1_000, ALICE, BOB, "UPDATE", 1, Some("bt"), Some(OFFER_1AUDIO)),
        resp(1_001, ALICE, BOB, 491, 7, "UPDATE", None),
    ];
    let obs = Observation { own_socket: Some(ALICE.into()), ..Observation::default() };
    let out = NoNewOfferWhileOfferPending.eval(&WireView { msgs: &crossing, obs: &obs });
    let alice: Vec<_> = out.iter().filter(|f| f.emitter == ALICE).collect();
    assert_eq!(alice.len(), 1, "{out:?}");
    assert!(matches!(alice[0].decision, Decision::Undecidable(_)), "{out:?}");
}

/// An own offer that drew no response at all times out 64·T1 after it left, as
/// a 408 would end it (RFC 3261 §8.1.3.1): the next offer overtakes nothing. One
/// a provisional answered is still pending.
#[test]
fn an_offer_whose_request_timed_out_awaits_nothing() {
    let invite =
        |at_us, cseq| req(at_us, ALICE, BOB, "INVITE", cseq, Some("bt"), Some(OFFER_1AUDIO));
    let after =
        |second_at| violations(&NoNewOfferWhileOfferPending, &[invite(1, 2), invite(second_at, 3)]);
    assert_eq!(after(T1_64_US).len(), 1, "Timer B has not fired yet");
    assert!(after(1 + T1_64_US).is_empty());
    let trying = resp(2, BOB, ALICE, 100, 2, "INVITE", None);
    let heard = [invite(1, 2), trying, invite(1 + T1_64_US, 3)];
    assert_eq!(violations(&NoNewOfferWhileOfferPending, &heard).len(), 1);
}

/// alice's offerless INVITE: bob's 2xx restates the offer of his reliable 183
/// before her PRACK answers it (RFC 3262 §5), and her ACK carries `ack`.
fn restated_then_pracked(ack: Option<&str>) -> Vec<Msg> {
    vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_1xx(2, 183, 1, Some(AUDIO_OFFER)),
        resp(3, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_OFFER)),
        prack_on(4, "bt", Some(AUDIO_ANSWER)),
        resp(5, BOB, ALICE, 200, 2, "PRACK", None),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), ack),
    ]
}

/// The one answer closes the offer of the 183 and of the 2xx: alice's later
/// offer overtakes nothing, and bob owes it no refusal.
#[test]
fn a_prack_answers_the_offer_the_2xx_restated_before_it() {
    let mut msgs = restated_then_pracked(None);
    msgs.push(req(5_000, ALICE, BOB, "UPDATE", 3, Some("bt"), Some(OFFER_1AUDIO)));
    msgs.push(resp(5_001, BOB, ALICE, 200, 3, "UPDATE", Some(AUDIO_ANSWER)));
    assert!(violations_at(&NoNewOfferWhileOfferPending, &msgs, ALICE).is_empty());
    let f = violations(&UpdateOfferRefusedWhileOfferPending, &msgs);
    assert!(f.is_empty(), "{f:?}");
}

/// A description on the ACK of a round the PRACK already answered is one too
/// many.
#[test]
fn an_ack_body_after_a_prack_answered_the_restated_offer_is_flagged() {
    let msgs = restated_then_pracked(Some(STRAY_ANSWER));
    assert_eq!(violations(&AckBodyAfterCompleteOfferAnswer, &msgs).len(), 1);
}

/// Any response to the taken offer, a 100 included, shows the agent read it:
/// its own offer after it is charged at the very instant.
#[test]
fn an_offer_over_a_taken_one_already_responded_to_is_flagged() {
    let msgs = vec![
        req(1, BOB, ALICE, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        resp(1, ALICE, BOB, 100, 7, "INVITE", None),
        req(1, ALICE, BOB, "UPDATE", 1, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    assert_eq!(violations_at(&NoNewOfferWhileOfferPending, &msgs, ALICE).len(), 1);
}

/// A 100 naming no To-tag still answers the request of its branch: alice's
/// offer has not timed out 64·T1 later, and her next one overtakes it.
#[test]
fn a_100_without_a_to_tag_keeps_the_offer_from_timing_out() {
    let trying = Msg { to_tag: None, ..resp(2, BOB, ALICE, 100, 7, "INVITE", None) };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        trying,
        req(1 + T1_64_US, ALICE, BOB, "UPDATE", 8, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    assert_eq!(violations_at(&NoNewOfferWhileOfferPending, &msgs, ALICE).len(), 1);
}

/// An offer the agent took and never responded to is still owed its answer
/// 64·T1 later: only the agent's own request times out for it.
#[test]
fn a_taken_offer_left_unanswered_past_timer_b_still_blocks_the_next() {
    let msgs = vec![
        req(1, BOB, ALICE, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        req(1 + T1_64_US, ALICE, BOB, "UPDATE", 1, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    assert_eq!(violations_at(&NoNewOfferWhileOfferPending, &msgs, ALICE).len(), 1);
}

/// The INVITE's offer answered on one early dialog is still pending on
/// another, where the next offer overtakes it.
#[test]
fn an_answer_on_one_fork_leaves_the_invites_offer_pending_on_another() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        reliable_1xx(2, 183, 1, Some(AUDIO_ANSWER)),
        Msg { to_tag: Some("fork-b".to_string()), ..resp(3, BOB, ALICE, 180, 1, "INVITE", None) },
        req(5_000, ALICE, BOB, "UPDATE", 2, Some("fork-b"), Some(OFFER_1AUDIO)),
    ];
    assert_eq!(violations(&NoNewOfferWhileOfferPending, &msgs).len(), 1);
}

/// Each early dialog of a fork walks its own rounds (RFC 3261 §13.1): an offer
/// on one overtakes no offer pending on another, and does overtake one pending
/// on its own.
#[test]
fn an_offer_on_one_early_dialog_overtakes_none_pending_on_another() {
    let update = |at_us, cseq, fork: &str| {
        req(at_us, ALICE, BOB, "UPDATE", cseq, Some(fork), Some(OFFER_1AUDIO))
    };
    let forks = vec![update(1, 2, "fork-a"), update(2, 2, "fork-b")];
    let out = run(&NoNewOfferWhileOfferPending, &forks);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(out.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{out:?}");
    let one = vec![update(1, 2, "fork-a"), update(2, 3, "fork-a")];
    assert_eq!(violations(&NoNewOfferWhileOfferPending, &one).len(), 1);
}

/// Away from the sender's socket the capture may reorder what it took and
/// sent (two offers crossing in flight, glare), or miss its answer: an offer
/// over a taken one is undecided there.
#[test]
fn an_offer_over_a_taken_one_off_the_senders_socket_is_undecided() {
    let crossing = vec![
        req(1, BOB, ALICE, "INVITE", 7, Some("bt"), Some(AUDIO_OFFER)),
        req(2, ALICE, BOB, "INVITE", 1, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    let out = run(&NoNewOfferWhileOfferPending, &crossing);
    let alice: Vec<_> = out.iter().filter(|f| f.emitter == ALICE).collect();
    assert_eq!(alice.len(), 1, "{out:?}");
    assert!(matches!(alice[0].decision, Decision::Undecidable(_)), "{out:?}");
    assert!(violations_at(&NoNewOfferWhileOfferPending, &crossing, BOB).is_empty());
}

/// A hop passing on the offer it took sends that request, under its CSeq: no
/// offer of its own over the taken one.
#[test]
fn an_offer_a_hop_passes_on_is_not_one_over_the_taken_one() {
    const HOP: &str = "10.0.0.9:5060";
    let msgs = vec![
        req(1, ALICE, HOP, "INVITE", 1, None, Some(OFFER_1AUDIO)),
        req(2, HOP, BOB, "INVITE", 1, None, Some(OFFER_1AUDIO)),
    ];
    assert!(violations(&NoNewOfferWhileOfferPending, &msgs).is_empty());
}

/// A refused offer awaits no answer (RFC 3264 §4): its sender's retry after
/// the `491` overtakes nothing (RFC 3311 §5.2).
#[test]
fn an_offer_retried_after_its_refusal_overtakes_nothing() {
    let msgs = vec![
        req(1, ALICE, BOB, "UPDATE", 2, Some("bt"), Some(OFFER_1AUDIO)),
        resp(2, BOB, ALICE, 491, 2, "UPDATE", None),
        req(3, ALICE, BOB, "UPDATE", 3, Some("bt"), Some(OFFER_1AUDIO)),
    ];
    assert!(violations(&NoNewOfferWhileOfferPending, &msgs).is_empty());
}

#[test]
fn a_delayed_offer_in_the_2xx_is_its_senders_own_offer() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        resp(2, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_OFFER)),
        req(3, ALICE, BOB, "ACK", 1, Some("bt"), Some(AUDIO_ANSWER)),
    ];
    let out = run(&NoNewOfferWhileOfferPending, &msgs);
    assert_eq!(out.len(), 1, "the 2xx offer is the one occasion: {out:?}");
    assert_eq!(out[0].emitter, BOB);
    assert!(matches!(out[0].decision, Decision::Compliant));
}

/// alice's PRACK of CSeq 2 acknowledging bob's `RSeq: 1` to her INVITE of
/// CSeq 1 on the early dialog `to_tag`, carrying `body`.
fn prack_on(at_us: u64, to_tag: &str, body: Option<&str>) -> Msg {
    Msg {
        head: Some(head("PRACK sip:bob@host SIP/2.0", "RAck: 1 1 INVITE\r\n", body)),
        ..req(at_us, ALICE, BOB, "PRACK", 2, Some(to_tag), body)
    }
}

/// alice's PRACK leaves bob's reliable 183 offer unanswered: bob's later
/// offers, the 2xx's description and a re-INVITE, overtake no offer of his.
#[test]
fn an_unanswered_reliable_offer_never_blocks_its_senders_later_offers() {
    let reinvite = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..req(7, BOB, ALICE, "INVITE", 9, Some("at"), Some(AUDIO_OFFER))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_1xx(2, 183, 1, Some(AUDIO_OFFER)),
        prack_on(3, "bt", None),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        resp(5, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_OFFER)),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), Some(AUDIO_ANSWER)),
        reinvite,
        Msg {
            from_tag: Some("bt".to_string()),
            to_tag: Some("at".to_string()),
            ..resp(8, ALICE, BOB, 200, 9, "INVITE", Some(AUDIO_ANSWER))
        },
    ];
    let out = run(&NoNewOfferWhileOfferPending, &msgs);
    let bobs: Vec<&Finding> = out.iter().filter(|f| f.emitter == BOB).collect();
    assert_eq!(bobs.iter().map(|f| f.anchor).collect::<Vec<_>>(), [4, 6], "{out:?}");
    assert!(bobs.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{out:?}");
}

/// A copy of alice's answering PRACK the view left unmarked is no offer of
/// hers: her later re-INVITE offer overtakes nothing, and the PRACK answers
/// once.
#[test]
fn an_unmarked_copy_of_an_answering_prack_is_no_offer() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_1xx(2, 183, 1, Some(AUDIO_OFFER)),
        prack_on(3, "bt", Some(AUDIO_ANSWER)),
        prack_on(4, "bt", Some(AUDIO_ANSWER)),
        resp(5, BOB, ALICE, 200, 2, "PRACK", None),
        resp(6, BOB, ALICE, 200, 1, "INVITE", None),
        req(7, ALICE, BOB, "ACK", 1, Some("bt"), None),
        req(8, ALICE, BOB, "INVITE", 3, Some("bt"), Some(T38_OFFER)),
        resp(9, BOB, ALICE, 200, 3, "INVITE", Some(T38_ANSWER)),
    ];
    let out = run(&NoNewOfferWhileOfferPending, &msgs);
    let alices: Vec<&Finding> = out.iter().filter(|f| f.emitter == ALICE).collect();
    assert_eq!(alices.iter().map(|f| f.anchor).collect::<Vec<_>>(), [7], "{out:?}");
    assert!(matches!(alices[0].decision, Decision::Compliant), "{out:?}");
    let answers: Vec<usize> =
        run(&AnswerMLineCountMatchesOffer, &msgs).iter().map(|f| f.anchor).collect();
    assert_eq!(answers, [2, 8], "the PRACK and the re-INVITE's 2xx answer once each");
}

/// bob offers in a reliable 183 on each of two forks before alice PRACKs
/// either: each early dialog carries its own session, and neither offer
/// overtakes the other.
#[test]
fn a_reliable_offer_on_each_of_two_forks_overtakes_nothing() {
    let fork = |at_us, tag: &str| Msg {
        to_tag: Some(tag.to_string()),
        ..reliable_1xx(at_us, 183, 1, Some(AUDIO_OFFER))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        fork(2, "f1"),
        fork(3, "f2"),
        prack_on(4, "f1", Some(AUDIO_ANSWER)),
        prack_on(5, "f2", Some(AUDIO_ANSWER)),
    ];
    let out = run(&NoNewOfferWhileOfferPending, &msgs);
    assert!(out.iter().all(|f| !f.violated()), "{out:?}");
}
