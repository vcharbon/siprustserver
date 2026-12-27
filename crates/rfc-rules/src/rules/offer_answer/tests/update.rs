//! UPDATE offers in early dialogs (RFC 3311 §5.1) and the UAS's refusal of
//! one it cannot take yet (§5.2).

use super::reliable_offer::{prack, reliable_183};
use super::*;
use crate::verdict::{EarlyOfferUnready, UpdateRefusalOwed};

const BOB_REOFFER: &str = "v=0\r\n\
o=bob 2 3 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n\
a=sendonly\r\n";

const ALICE_REOFFER: &str = "v=0\r\n\
o=alice 1 2 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n\
a=sendonly\r\n";

/// An UPDATE of CSeq `cseq` from `src` to `dst` on the early dialog.
fn update(at_us: u64, src: &str, dst: &str, cseq: u32, body: Option<&str>) -> Msg {
    req(at_us, src, dst, "UPDATE", cseq, Some("bt"), body)
}

fn early(msgs: &[Msg]) -> Vec<Finding> {
    run(&EarlyUpdateOfferAfterReliableAnswer, msgs)
}

fn refusals(msgs: &[Msg]) -> Vec<Finding> {
    run(&UpdateOfferRefusedWhileOfferPending, msgs)
}

/// alice's offer, answered in bob's reliable 183.
fn reliable_answer() -> Vec<Msg> {
    vec![req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)), reliable_183(2, AUDIO_ANSWER)]
}

#[test]
fn a_callee_offer_before_the_prack_of_its_reliable_answer_is_flagged() {
    let mut msgs = reliable_answer();
    msgs.push(update(3, BOB, ALICE, 1, Some(BOB_REOFFER)));
    let f = early(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (2, BOB));
    let Decision::Violated(Evidence::EarlyOfferUnready(EarlyOfferUnready {
        role, missing, ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!(role, "callee");
    assert!(missing.contains("PRACK"), "{missing}");
}

#[test]
fn a_callee_offer_after_the_prack_of_its_reliable_answer_is_compliant() {
    let mut msgs = reliable_answer();
    msgs.push(prack(3, ""));
    msgs.push(update(4, BOB, ALICE, 1, Some(BOB_REOFFER)));
    let f = early(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

#[test]
fn a_caller_offer_after_an_unreliable_answer_is_flagged_and_after_a_reliable_one_is_not() {
    let unreliable = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp(2, BOB, ALICE, 183, 1, "INVITE", Some(AUDIO_ANSWER)),
        update(3, ALICE, BOB, 2, Some(ALICE_REOFFER)),
    ];
    let f = violations(&EarlyUpdateOfferAfterReliableAnswer, &unreliable);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (2, ALICE));

    let mut reliable = reliable_answer();
    reliable.push(update(3, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    assert!(violations(&EarlyUpdateOfferAfterReliableAnswer, &reliable).is_empty());
}

#[test]
fn an_offer_in_the_183_admits_the_callers_update_once_her_prack_answered_it() {
    let before = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, AUDIO_OFFER),
        update(3, ALICE, BOB, 2, Some(ALICE_REOFFER)),
    ];
    assert_eq!(violations(&EarlyUpdateOfferAfterReliableAnswer, &before).len(), 1);

    let after = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, AUDIO_OFFER),
        prack(3, AUDIO_ANSWER),
        update(4, ALICE, BOB, 3, Some(ALICE_REOFFER)),
    ];
    assert!(violations(&EarlyUpdateOfferAfterReliableAnswer, &after).is_empty());
}

/// A 2xx on one fork ends the INVITE: an early dialog of another fork
/// lingers out of §5.1's reach.
#[test]
fn an_update_on_a_fork_after_the_invites_2xx_is_no_occasion() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp_fork(2, 180, 1, "fork-x", None),
        resp_fork(3, 200, 1, "fork-y", Some(AUDIO_ANSWER)),
        req(4, ALICE, BOB, "UPDATE", 2, Some("fork-x"), Some(ALICE_REOFFER)),
    ];
    assert!(early(&msgs).is_empty());
}

#[test]
fn an_update_on_a_confirmed_dialog_is_no_occasion_and_an_unseen_invite_decides_nothing() {
    let confirmed = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp(2, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_ANSWER)),
        update(3, BOB, ALICE, 1, Some(BOB_REOFFER)),
    ];
    assert!(early(&confirmed).is_empty());

    let unseen = vec![update(1, BOB, ALICE, 1, Some(BOB_REOFFER))];
    let f = early(&unseen);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

/// alice's confirmed call: offer, 200 answer, ACK.
fn confirmed() -> Vec<Msg> {
    one_round(AUDIO_OFFER, AUDIO_ANSWER)
}

fn owed_status(f: &Finding) -> u16 {
    let Decision::Violated(Evidence::UpdateRefusalOwed(UpdateRefusalOwed { owed_status, .. })) =
        &f.decision
    else {
        panic!("{:?}", f.decision);
    };
    *owed_status
}

#[test]
fn an_update_over_one_awaiting_its_final_draws_500() {
    for (status, violated) in [(500, false), (200, true), (491, true), (488, false)] {
        let mut msgs = confirmed();
        msgs.push(update(4, ALICE, BOB, 2, Some(ALICE_REOFFER)));
        msgs.push(update(5, ALICE, BOB, 3, Some(ALICE_REOFFER)));
        msgs.push(resp(6, BOB, ALICE, status, 3, "UPDATE", None));
        let f: Vec<_> = refusals(&msgs).into_iter().filter(|f| f.anchor == 5).collect();
        assert_eq!(f.len(), 1, "{status}: {f:?}");
        assert_eq!(f[0].violated(), violated, "{status}: {:?}", f[0].decision);
        if violated {
            assert_eq!(owed_status(&f[0]), 500);
        }
    }
}

#[test]
fn an_offer_crossing_the_uass_own_draws_491() {
    for (status, violated) in [(491, false), (500, true), (200, true)] {
        let mut msgs = confirmed();
        msgs.push(update(4, BOB, ALICE, 1, Some(BOB_REOFFER)));
        msgs.push(update(5, ALICE, BOB, 2, Some(ALICE_REOFFER)));
        msgs.push(resp(6, BOB, ALICE, status, 2, "UPDATE", None));
        let f = refusals(&msgs);
        assert_eq!(f.len(), 1, "{status}: {f:?}");
        assert_eq!((f[0].anchor, f[0].emitter.as_str()), (5, BOB));
        assert_eq!(f[0].violated(), violated, "{status}: {:?}", f[0].decision);
        if violated {
            assert_eq!(owed_status(&f[0]), 491);
        }
    }
}

/// alice's UPDATE reaches bob behind her higher-numbered INFO, a first copy
/// lost: his 500 refuses it out of order (RFC 3261 §12.2.2), his own offer
/// pending or not; a 200 to it still breaches §5.2.
#[test]
fn an_update_taken_behind_a_higher_cseq_may_draw_500_over_the_uass_own_offer() {
    for (status, violated) in [(500, false), (491, false), (200, true)] {
        let mut msgs = confirmed();
        msgs.push(req(4, ALICE, BOB, "INFO", 3, Some("bt"), None));
        msgs.push(update(5, BOB, ALICE, 1, Some(BOB_REOFFER)));
        msgs.push(update(6, ALICE, BOB, 2, Some(ALICE_REOFFER)));
        msgs.push(resp(7, BOB, ALICE, status, 2, "UPDATE", None));
        let f = refusals(&msgs);
        assert_eq!(f.len(), 1, "{status}: {f:?}");
        assert_eq!(f[0].violated(), violated, "{status}: {:?}", f[0].decision);
    }
}

/// An offer bob took in the INVITE and answered only in an unreliable 183 is
/// unanswered: alice's early UPDATE offer draws 500, never 491.
#[test]
fn an_offer_over_a_taken_unanswered_one_draws_500() {
    for (status, violated) in [(500, false), (491, true)] {
        let msgs = vec![
            req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
            resp(2, BOB, ALICE, 183, 1, "INVITE", Some(AUDIO_ANSWER)),
            update(3, ALICE, BOB, 2, Some(ALICE_REOFFER)),
            resp(4, BOB, ALICE, status, 2, "UPDATE", None),
        ];
        let f = refusals(&msgs);
        assert_eq!(f.len(), 1, "{status}: {f:?}");
        assert_eq!(f[0].violated(), violated, "{status}: {:?}", f[0].decision);
    }
}

#[test]
fn a_final_with_nothing_pending_is_compliant_and_a_relayed_one_is_undecided() {
    let mut msgs = confirmed();
    msgs.push(update(4, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    msgs.push(resp(5, BOB, ALICE, 200, 2, "UPDATE", Some(AUDIO_ANSWER)));
    let f = refusals(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);

    let mut relayed = confirmed();
    relayed.push(update(4, BOB, ALICE, 1, Some(BOB_REOFFER)));
    relayed.push(update(5, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    let other_call = resp(6, "10.0.0.3:5060", BOB, 200, 9, "UPDATE", Some(AUDIO_ANSWER));
    relayed.push(Msg { call_id: "cid-2@host".to_string(), ..other_call });
    relayed.push(resp(7, BOB, ALICE, 200, 2, "UPDATE", Some(AUDIO_ANSWER)));
    let f: Vec<_> = refusals(&relayed).into_iter().filter(|f| f.anchor == 6).collect();
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

/// bob's 200 answers alice's UPDATE once he sent it, though it never reached
/// her: a copy of that UPDATE arriving after it, as a takeover relay re-sends
/// it, opens nothing, his re-sent 200 is a repeat, and his 200 to her next
/// UPDATE answers it against a quiet dialog.
#[test]
fn an_update_copy_after_the_uass_final_opens_nothing() {
    let mut msgs = confirmed();
    msgs.push(update(4, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    msgs.push(resp(5, BOB, ALICE, 200, 2, "UPDATE", Some(AUDIO_ANSWER)));
    msgs.push(update(6, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    msgs.push(Msg { repeat: true, ..resp(7, BOB, ALICE, 200, 2, "UPDATE", Some(AUDIO_ANSWER)) });
    msgs.push(update(8, ALICE, BOB, 3, Some(ALICE_REOFFER)));
    msgs.push(resp(9, BOB, ALICE, 200, 3, "UPDATE", Some(AUDIO_ANSWER)));
    let f = refusals(&msgs);
    assert_eq!(f.iter().map(|f| f.anchor).collect::<Vec<_>>(), [4, 8], "{f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}

/// bob's own offer was refused before he answered alice's crossing one: his
/// 2xx answers it against a quiet dialog, and no two offers cross.
#[test]
fn a_final_after_the_uass_own_offer_was_refused_is_compliant() {
    let mut msgs = confirmed();
    msgs.push(update(4, BOB, ALICE, 1, Some(BOB_REOFFER)));
    msgs.push(update(5, ALICE, BOB, 2, Some(ALICE_REOFFER)));
    msgs.push(Msg {
        src: ALICE.into(),
        dst: BOB.into(),
        ..resp(6, BOB, ALICE, 491, 1, "UPDATE", None)
    });
    msgs.push(resp(7, BOB, ALICE, 200, 2, "UPDATE", Some(AUDIO_ANSWER)));
    let f = refusals(&msgs);
    assert_eq!(f.len(), 2, "alice's 491 and bob's 200: {f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}
