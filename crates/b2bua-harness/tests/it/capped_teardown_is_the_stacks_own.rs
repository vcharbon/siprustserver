//! A call that a refused request takes past a per-call cap is torn down by
//! this stack, for its own reason: the BYE and the CANCEL it sends are new
//! requests (RFC 3261 §8.1.1), their `Reason` their sender's statement (RFC
//! 3326 §2). alice is non-compliant on purpose: her BYEs name a dialog nobody
//! gave her (§12.2.2) and are refused 481. They asked for no teardown, so
//! nothing they carry reaches either party: no header, no body, no hop count.

use b2bua::config::Cap;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::TerminationCause;
use scenario_harness::callflow::OFFER_SDP;
use scenario_harness::{Dialog, InDialogRequest};
use sip_message::generators::InDialogMethod;
use sip_message::SipRequest;

/// The record-size cap of the scene that crosses it.
const RECORD_CAP: u64 = 64 << 10;

/// The length of the To-tags whose records cross [`RECORD_CAP`].
const LONG_TAG: usize = 15_000;

/// The message cap of the answered call that crosses it.
const MESSAGE_CAP: u64 = 10;

/// The most refused requests a scene sends before it gives up on its cap.
const MOST_SENT: usize = 20;

/// What the stack's teardown states on its BYEs past the message cap.
const CAP_REASON: &str = "SIP;cause=503;text=\"message-cap-exceeded\"";

/// The hop count a request this stack originates starts from (§8.1.1.6).
const FRESH_HOPS: &str = "70";

/// A call under the message cap of `messages` and [`RECORD_CAP`].
async fn scene(name: &str, messages: u64) -> B2buaScene {
    let s = B2buaScene::with_b2bua(name, move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(move |c| {
            c.cdr.message_ring = 32;
            c.max_messages_per_call = messages;
            c.caps.record_bytes = RECORD_CAP;
        })
    })
    .await;
    s.h.allow_violation(
        "mid-dialog-tags",
        "alice's BYEs under To-tags nobody gave are the deviation under test (§12.2.2)",
    );
    s
}

/// `bye` under the To-tag `tag`, which names no dialog, one hop left, with a
/// cause, an end-to-end header and a body of alice's.
fn foreign<'a>(bye: InDialogRequest<'a>, tag: &str) -> InDialogRequest<'a> {
    bye.with_to_tag(tag)
        .max_forwards(1)
        .with_header("Reason", "Q.850;cause=16")
        .with_header("User-to-User", "0045737472616e676572;encoding=hex")
        .with_body("application/octet-stream", b"a stranger's".to_vec())
}

/// alice's [`foreign`] BYE on her answered call: 481. It spends nothing of her
/// dialog's CSeq space (§12.2.1.1).
async fn refused(dialog: &mut Dialog, tag: &str) {
    let cseq = dialog.local_cseq();
    let mut bye = foreign(dialog.send_request(InDialogMethod::Bye), tag).send().await;
    dialog.set_local_cseq(cseq);
    bye.expect(481).await;
}

/// Every value of `name` on `req`.
fn values<'a>(req: &'a SipRequest, name: &str) -> Vec<&'a str> {
    let named = req.headers().iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    named.map(|h| h.value.as_str()).collect()
}

/// `req` carries nothing of alice's refused BYEs, its `Reason` lines being
/// `reasons`.
fn assert_the_stacks_own(req: &SipRequest, toward: &str, reasons: &[&str]) {
    let carried = ["Reason", "User-to-User", "Content-Type", "Max-Forwards"];
    let carried = carried.map(|name| (name, values(req, name)));
    let own = [
        ("Reason", reasons.to_vec()),
        ("User-to-User", vec![]),
        ("Content-Type", vec![]),
        ("Max-Forwards", vec![FRESH_HOPS]),
    ];
    let body = String::from_utf8_lossy(req.body());
    assert_eq!((carried, body.as_ref()), (own, ""), "toward {toward}");
}

/// Each leg takes a BYE of the stack's own, stating `reasons`, and the call is
/// reaped with one CDR.
async fn both_legs_take_the_stacks_bye(s: &B2buaScene, reasons: &[&str]) {
    for (agent, toward) in [(&s.alice, "alice"), (&s.bob, "bob")] {
        let mut bye = agent.receive("BYE").await;
        assert_the_stacks_own(bye.request(), toward, reasons);
        bye.respond(200, "OK").await;
    }
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
}

/// The message cap ended the call, and its CDR says so.
fn assert_the_message_cap_ended_it(s: &B2buaScene) {
    assert_eq!(s.b2bua.metrics().message_cap_terminated_total(), 1);
    let cause = s.b2bua.cdr_records()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::MessageCap));
}

#[tokio::test(start_paused = true)]
async fn a_refused_bye_past_the_message_cap_lends_the_byes_nothing() {
    let s = scene("capped-own-bye", MESSAGE_CAP).await;
    let mut dialog = s.establish().await;
    let ended = || s.b2bua.metrics().message_cap_terminated_total() > 0;
    for n in 0..MOST_SENT {
        if ended() {
            break;
        }
        refused(&mut dialog, &format!("nobody-{n}")).await;
    }
    assert!(ended(), "the message cap ended the call");
    both_legs_take_the_stacks_bye(&s, &[CAP_REASON]).await;
    assert_the_message_cap_ended_it(&s);
    let _ = s.finish().await;
}

/// The callee still rings: his INVITE is CANCELled, the caller's answered 503.
/// The INVITE and the 180 fill the cap, so one BYE crosses it.
#[tokio::test(start_paused = true)]
async fn a_refused_bye_past_the_message_cap_lends_the_cancel_nothing() {
    let s = scene("capped-own-cancel", 2).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    call.expect(180).await;
    foreign(call.send_request(InDialogMethod::Bye), "nobody").send().await.expect(481).await;
    call.expect(503).await;
    let mut cancel = s.bob.receive("CANCEL").await;
    assert_the_stacks_own(cancel.request(), "bob", &[]);
    cancel.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    assert_the_message_cap_ended_it(&s);
    let _ = s.finish().await;
}

/// The deployment states no cause of its own, so these BYEs carry none.
#[tokio::test(start_paused = true)]
async fn a_refused_bye_past_the_record_cap_lends_the_byes_nothing() {
    let s = scene("capped-own-record", 1_000).await;
    let mut dialog = s.establish().await;
    let tripped = || s.b2bua.metrics().cap_trips_of(Cap::RecordBytes) > 0;
    for n in 0..MOST_SENT {
        if tripped() {
            break;
        }
        refused(&mut dialog, &format!("{n}-{}", "t".repeat(LONG_TAG))).await;
    }
    assert!(tripped(), "the record-size cap tripped");
    both_legs_take_the_stacks_bye(&s, &[]).await;
    let _ = s.finish().await;
}
