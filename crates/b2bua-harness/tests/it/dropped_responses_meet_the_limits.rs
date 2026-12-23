//! A response the dialog gate drops unread is a message of the call all the
//! same: it counts toward both limits of the call's window (ADR-0057), and the
//! one that passes a limit ends the call. bob is non-compliant on purpose: on
//! an answered call he never stops sending a response nobody waits for. Every
//! copy draws nothing, until the call ends with a BYE to each leg.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::TerminationCause;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Dialog;
use sip_message::generators::InDialogMethod;

use crate::common::late_2xx::{last_2xx, late_200};

/// The messages limit of the scenes.
const MESSAGES: i64 = 20;

/// Past every client transaction of an answered request (RFC 3261 §17.1.2.2
/// Timer K, §17.1.1.2 Timer D), so a copy matches none.
const NO_TRANSACTION: Duration = Duration::from_secs(33);

/// Past a copy's transit.
const LANDED: Duration = Duration::from_millis(250);

async fn scene(name: &str) -> B2buaScene {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.max_messages_per_call = MESSAGES.unsigned_abs();
        })
    })
    .await;
    for rule in ["single-final-per-server-txn", "mid-dialog-tags"] {
        s.h.allow_violation(rule, "bob's responses nobody waits for are the deviation under test");
    }
    s
}

/// bob sends `response` until the call ends. Each copy counts one message and
/// one event, and the one past the limit ends the call.
async fn the_copies_end_the_call(s: B2buaScene, dialog: &Dialog, response: &[u8]) {
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let taken = || {
        let call = s.b2bua.live_call(&call_ref).expect("the call is live");
        (call.message_count.expect("counted"), call.event_count.expect("counted"))
    };
    let before = taken();
    for copy in 1..=MESSAGES - before.0 {
        s.bob.try_send_datagram(response, s.b2bua.addr).await.expect("the copy leaves");
        s.h.advance(LANDED).await;
        assert_eq!(taken(), (before.0 + copy, before.1 + copy), "after copy {copy}");
    }
    assert_eq!(s.b2bua.metrics().message_cap_terminated_total(), 0, "at the limit");
    s.bob.try_send_datagram(response, s.b2bua.addr).await.expect("the copy leaves");
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let cdrs = s.b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR");
    let cause = cdrs[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::MessageCap));
    s.finish().await;
}

/// bob's 200 to an INFO, under a From-tag that is no tag of this stack's: it
/// answers nothing (RFC 3261 §8.1.3.2, §12.2.1.2).
#[tokio::test(start_paused = true)]
async fn stray_responses_end_the_call_on_the_messages_limit() {
    let s = scene("dropped-stray").await;
    let mut dialog = s.establish().await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    s.h.advance(NO_TRANSACTION).await;
    let answer = String::from_utf8(last_2xx(&s.h, s.bob.addr(), s.b2bua.addr)).expect("text");
    let from = answer.split("\r\n").find(|l| l.starts_with("From:")).expect("its From");
    let stray = answer.replace(from, &format!("{from}-of-nobody"));
    the_copies_end_the_call(s, &dialog, stray.as_bytes()).await;
}

/// bob's 200 to a re-INVITE he rejected 488: it is owed nothing (RFC 6026
/// §7.2).
#[tokio::test(start_paused = true)]
async fn a_2xx_to_an_ended_round_ends_the_call_on_the_messages_limit() {
    let s = scene("dropped-round-ended").await;
    let mut dialog = s.establish().await;
    let mut rejected = dialog.reinvite(Some(OFFER_SDP)).await;
    s.bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    rejected.expect(488).await;
    s.bob.receive("ACK").await;
    let mut taken = dialog.reinvite(Some(OFFER_SDP)).await;
    let cseq = dialog.local_cseq();
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    taken.expect(200).await;
    dialog.ack_for(cseq, None).await;
    s.bob.receive("ACK").await;
    s.h.advance(NO_TRANSACTION).await;
    let late = late_200(&s.h, s.b2bua.addr, s.bob.addr(), 1, 2);
    the_copies_end_the_call(s, &dialog, &late).await;
}
