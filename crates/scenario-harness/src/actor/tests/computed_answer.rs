//! A party answers each offer out of its own description, within what the
//! offer lists (RFC 3264 §6): a held stream in the direction it allows, a
//! format the offer lacks dropped, and every changed answer one version up on
//! the dialog (§8).

use super::testkit::caller_spec;
use crate::actor::*;
use crate::Harness;

const ALICE: &str =
    "v=0\r\no=alice 5 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0 8\r\n";
const BOB: &str =
    "v=0\r\no=bob 7 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
const BOB_HOLD: &str = "v=0\r\no=bob 7 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=sendonly\r\n";
const BOB_RESUME: &str =
    "v=0\r\no=bob 7 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 8\r\n";

#[tokio::test(start_paused = true)]
async fn a_party_answers_a_hold_and_a_resume_within_each_offer() {
    let h = Harness::new("actor-computed-answer").describe(
        "bob holds alice then resumes her: she answers his sendonly PCMA offer recvonly PCMA one \
         version up, then his PCMU and PCMA offer with her own description one version up again",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let bob_task = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut invite = bob.receive("INVITE").await;
            invite.respond(200, "OK").with_sdp(BOB).await;
            let mut dialog = invite.dialog();
            bob.receive("ACK").await;
            let mut answers = Vec::new();
            for offer in [BOB_HOLD, BOB_RESUME] {
                let mut reinvite = dialog.reinvite(Some(offer)).await;
                let ok = reinvite.expect(200).await;
                answers
                    .push(String::from_utf8(ok.sdp().expect("an answer").to_vec()).expect("utf-8"));
                dialog.ack_for(ok.cseq().seq(), None).await;
            }
            let mut bye =
                dialog.send_request(sip_message::generators::InDialogMethod::Bye).send().await;
            bye.expect(200).await;
            answers
        })
    };
    let mut spec = caller_spec(
        "alice",
        &alice,
        ("bob", bob.clone()),
        vec![Goal::new(Barrier::None, GoalStep::Invite { callee: "bob", plan: None })],
    );
    spec.media = MediaState::offer(ALICE);
    let plan = CallPlan {
        actors: vec![spec],
        plan: vec![phase("established", |s| s.leg_at_least("alice", LegPhase::Confirmed))],
        settle: SettleBarrier::default_ceiling(),
        automatics: Automatics::default(),
        delta_policy: None,
        reception_observer: None,
    };
    let verdict = run_call(plan, std::time::Duration::from_secs(20)).await;
    assert!(verdict.is_ok(), "the call completes, got {verdict:?}");
    let answers = bob_task.await.expect("bob's side completes");
    let held = "v=0\r\no=alice 5 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=recvonly\r\n";
    assert_eq!(answers[0], held);
    assert_eq!(answers[1], ALICE.replace("o=alice 5 1", "o=alice 5 3"));
    h.finish().await;
}
