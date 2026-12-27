//! Offers on two forks' early dialogs (RFC 3311 §5.1, RFC 3261 §12.1.2): each
//! early dialog carries its own session, so an offer outstanding on one is no
//! glare with an offer on the other (RFC 3311 §5.2).

use std::time::Duration;

use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use crate::actor::*;
use crate::realcall::InvitePlan;
use crate::{Harness, ANSWER_SDP};

/// The finals to UPDATE on the harness wire, each with the To tag of the
/// dialog it rode, in order.
fn update_finals(h: &Harness) -> Vec<(u16, String, String)> {
    h.wire_entries()
        .iter()
        .filter_map(|e| match CustomParser::new().parse(&e.raw).ok()? {
            SipMessage::Response(r) if r.status() >= 200 && r.cseq().method() == "UPDATE" => {
                Some((
                    r.status(),
                    r.from().tag().unwrap_or_default().to_string(),
                    r.to().tag().unwrap_or_default().to_string(),
                ))
            }
            _ => None,
        })
        .collect()
}

/// Bob rings on f1 and f2, both reliable; alice offers in an UPDATE on f1
/// while bob offers in an UPDATE on f2, the two crossing on a 50 ms path, each
/// arriving 25 ms after its receiver sent its own. Neither offer is
/// outstanding on the other's dialog, so each is answered 2xx; f2 then wins.
#[tokio::test(start_paused = true)]
async fn crossing_updates_on_two_forks_are_no_glare() {
    let h = Harness::with_transit_delay("actor-fork-updates-cross", 50).describe(
        "reliable 183(f1)+183(f2), both PRACKed; alice's early UPDATE on f1 crosses bob's on \
         f2; each is answered 200, f2 wins",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let plan = InvitePlan {
        via: bob.addr(),
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![("Supported".to_string(), "100rel".to_string())],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    let both = Barrier::AllConfirmed(&["alice", "bob"]);
    let caller = super::testkit::caller_spec(
        "alice",
        &alice,
        ("bob", bob.clone()),
        vec![
            Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) }),
            Goal::new(Barrier::None, GoalStep::UpdateEarly).after(Duration::from_millis(225)),
            Goal::new(both, GoalStep::Bye),
        ],
    );
    let bob_updated = Barrier::pred("bob_updated", |s| {
        s.leg("bob").responses().iter().any(|f| f.cseq_method == "UPDATE" && f.status < 300)
    });
    let callee = ActorSpec {
        role: "bob",
        agent: bob.clone(),
        disposition: Disposition::Held,
        media: MediaState::answer(ANSWER_SDP),
        goals: vec![
            Goal::new(Barrier::None, GoalStep::Ring { forks: &["f1", "f2"], reliable: true }),
            Goal::new(
                Barrier::None,
                GoalStep::EarlyRequest { method: InDialogMethod::Update, fork: Some("f2") },
            )
            .after(Duration::from_millis(250)),
            Goal::new(
                bob_updated,
                GoalStep::Answer { winner: Some(ForkWinner::Tag("f2")), loser_late_200: None },
            ),
        ],
        invite_targets: vec![],
        via: None,
        feed: CtxFeed::default(),
        cseq: None,
        delayed: vec![],
        answers: Default::default(),
        side_acts: Default::default(),
        claim: None,
    };
    let call = CallPlan {
        actors: vec![caller, callee],
        plan: vec![super::testkit::established_phase()],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    };
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the forked call settles, got {verdict:?}");

    let finals = update_finals(&h);
    let forks: std::collections::BTreeSet<&str> = finals
        .iter()
        .map(|(_, from, to)| if from.starts_with('f') { from.as_str() } else { to.as_str() })
        .collect();
    assert_eq!(forks.len(), 2, "the two UPDATEs ride two forks: {finals:?}");
    assert!(finals.iter().all(|(status, ..)| *status == 200), "no UPDATE is refused: {finals:?}");
    h.finish().await;
}

/// Two UPDATEs crossing on f1 are each refused `491`, and neither is sent
/// again once f2 won: their dialog is over (RFC 3261 §13.2.2.4), and f2's was
/// never asked.
#[tokio::test(start_paused = true)]
async fn an_update_refused_on_a_fork_that_lost_is_not_retried() {
    let h = Harness::with_transit_delay("actor-refused-update-lost-fork", 50).describe(
        "reliable 183(f1)+183(f2); alice's and bob's early UPDATEs cross on f1, refused 491 \
         both; f2 wins before either back-off ends",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let plan = InvitePlan {
        via: bob.addr(),
        from: None,
        to: None,
        ruri: None,
        call_id: None,
        headers: vec![("Supported".to_string(), "100rel".to_string())],
        rewrite: Default::default(),
        presentation: Default::default(),
    };
    let crossed = Barrier::received("asked", "bob", "UPDATE");
    let both = Barrier::AllConfirmed(&["alice", "bob"]);
    let goals = vec![
        Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: Some(plan) }),
        Goal::new(Barrier::None, GoalStep::UpdateEarly).after(Duration::from_millis(225)),
        Goal::new(both, GoalStep::Bye).after(Duration::from_secs(4)),
    ];
    let caller = super::testkit::caller_spec("alice", &alice, ("bob", bob.clone()), goals);
    let mut callee = super::testkit::scripted_spec(
        "bob",
        &bob,
        vec![
            Goal::new(Barrier::None, GoalStep::Ring { forks: &["f1", "f2"], reliable: true }),
            Goal::new(
                Barrier::None,
                GoalStep::EarlyRequest { method: InDialogMethod::Update, fork: Some("f1") },
            )
            .after(Duration::from_millis(250)),
            Goal::new(
                crossed,
                GoalStep::Answer { winner: Some(ForkWinner::Tag("f2")), loser_late_200: None },
            )
            .after(Duration::from_millis(100)),
        ],
    );
    callee.disposition = Disposition::Held;
    let call = CallPlan {
        actors: vec![caller, callee],
        plan: vec![super::testkit::established_phase()],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
    };
    let verdict = run_call(call, Duration::from_secs(10)).await;
    assert!(verdict.is_ok(), "the forked call settles, got {verdict:?}");
    let finals = update_finals(&h);
    let on_f1 =
        |(status, from, to): &(u16, String, String)| *status == 491 && (from == "f1" || to == "f1");
    assert!(finals.len() == 2 && finals.iter().all(on_f1), "refused once each: {finals:?}");
    h.finish().await;
}
