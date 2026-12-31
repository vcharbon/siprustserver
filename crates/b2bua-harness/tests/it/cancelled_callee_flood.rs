//! A callee whose INVITE this stack CANCELled may still answer it as a proxy
//! that forks does, under a new To-tag each time (RFC 3261 §12.1.2, §16.7),
//! until its final or the teardown's end. What a call going away takes stays
//! bounded: an unreliable provisional under a new tag opens no dialog; a
//! reliable one is PRACKed (RFC 3262 §4) and a 2xx ACKed and BYEd
//! (§13.2.2.4), each on a dialog the record keeps, up to twice the messages a
//! live call takes in a window and twice the record's size cap. Past either the
//! call is ended with its CDR, and what still comes is answered on no call's
//! behalf.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::Call;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{ServerTxn, WaiverScope};

const CALL_ID: &str = "cancelled-flood@127.0.0.1";
const FROM_TAG: &str = "cancelled-flood-tag";

/// Past a message's two hops and short of a first retransmission.
const HOPS: Duration = Duration::from_millis(300);

/// The record-size cap of the scenes that fill the record.
const RECORD_CAP: u64 = 32 << 10;

/// alice's INVITE rings at bob, then she gives up: his leg is CANCELled, the
/// call going away.
async fn cancelled(name: &str, tune: fn(&mut b2bua::B2buaConfig)) -> (B2buaScene, ServerTxn) {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(tune)
    })
    .await;
    let invite = s.alice.invite(&s.bob).identity(CALL_ID, FROM_TAG).with_sdp(OFFER_SDP);
    let mut call = invite.with_header("Supported", "100rel").through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_to_tag("rang").await;
    call.expect(180).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    (s, uas)
}

/// The call as its worker holds it.
fn held(s: &B2buaScene) -> Call {
    let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
    s.b2bua.live_call(&call_ref).expect("the call is going away")
}

/// The 2xx of `s`'s bob crosses the CANCEL he takes: a proxy forked the
/// INVITE, and the branch that answers had not seen it.
fn answers_behind_the_cancel(s: &B2buaScene) {
    let why = "a branch of a forking proxy answers ahead of the CANCEL that reaches it";
    s.h.waive(WaiverScope::rule("no-200-after-cancel", why).on_party("bob"));
}

/// The most dialogs a leg of `call` holds, and its record's length.
fn size(call: &Call) -> (usize, usize) {
    let dialogs = call.b_legs.iter().map(|l| l.dialogs.len()).max().unwrap_or(0);
    (dialogs, serde_json::to_vec(call).expect("a record").len())
}

/// bob's `status` under the tag `tag`, reliable where it states an `RSeq`.
async fn answer(uas: &mut ServerTxn, status: u16, tag: &str, reliable: bool) {
    let resp = uas.respond(status, "Forked").with_to_tag(tag);
    let resp = if status == 200 { resp.with_sdp(ANSWER_SDP) } else { resp };
    match reliable {
        true => resp.with_header("Require", "100rel").with_header("RSeq", "1").await,
        false => resp.await,
    }
}

/// bob hears `method` on the dialog `tag` names, answering 200 the BYE copies
/// of the others.
async fn hears_under(s: &B2buaScene, method: &str, tag: &str) {
    loop {
        let heard = s.bob.try_receive_tolerating_blocking(method, &["BYE"]).await;
        let (mut request, _) = heard.expect("the request on the dialog");
        let named = request.request().to().tag() == Some(tag);
        if method == "BYE" {
            request.respond(200, "OK").await;
        }
        if named {
            return;
        }
    }
}

/// Behind the CANCEL each new ring opens no dialog and grows no record; a 2xx
/// under yet another tag is still ACKed and BYEd, and the call still ends with
/// its one CDR.
#[tokio::test(start_paused = true)]
async fn a_new_ring_behind_the_cancel_opens_no_dialog() {
    let (s, mut uas) = cancelled("cancelled-flood-rings", |_| {}).await;
    answers_behind_the_cancel(&s);
    let before = size(&held(&s));
    for n in 0..30 {
        answer(&mut uas, 180, &format!("fork-{n}"), false).await;
    }
    s.h.advance(HOPS).await;
    let after = size(&held(&s));
    assert_eq!(after.0, before.0, "no dialog for a ring behind the CANCEL");
    assert!(after.1 <= before.1 + 16, "the record holds its counts alone: {before:?} {after:?}");
    answer(&mut uas, 200, "answered", false).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some("answered"));
    let mut bye = s.bob.receive("BYE").await;
    assert_eq!(bye.request().to().tag(), Some("answered"));
    bye.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    let _ = s.finish().await;
}

/// Each reliable ring under a new tag is PRACKed on its dialog, until the call
/// took twice the messages of a live call's window: it ends then, with its CDR.
#[tokio::test(start_paused = true)]
async fn reliable_rings_behind_the_cancel_end_the_call_past_its_message_limit() {
    let (s, mut uas) =
        cancelled("cancelled-flood-reliable", |c| c.max_messages_per_call = 20).await;
    for n in 0..8 {
        answer(&mut uas, 183, &format!("fork-{n}"), true).await;
        s.bob.receive("PRACK").await.respond(200, "OK").await;
    }
    assert_eq!(size(&held(&s)).0, 9, "one dialog a fork");
    for n in 8..50 {
        answer(&mut uas, 183, &format!("fork-{n}"), true).await;
    }
    s.h.advance(HOPS).await;
    assert_eq!(s.b2bua.active_calls(), 0, "ended past the limit");
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    let _ = s.bob.drain().await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    let _ = s.finish().await;
}

/// Answers under long new tags fill the record of the call going away: it ends
/// at twice the record's size cap, with its CDR. The next copy of the 2xx that
/// passed it is ACKed and BYEd (RFC 3261 §13.3.1.4).
#[tokio::test(start_paused = true)]
async fn long_tags_behind_the_cancel_end_the_call_past_twice_the_record_cap() {
    for (status, reliable) in [(183, true), (200, false)] {
        let (s, mut uas) =
            cancelled("cancelled-flood-tags", |c| c.caps.record_bytes = RECORD_CAP).await;
        match reliable {
            true => {
                let why = "the turn that passes the cap is discarded whole (ADR-0057 §4)";
                let rule = WaiverScope::rule("unacked-reliable-provisional", why);
                s.h.waive(rule.on_party("b2bua"));
            }
            false => answers_behind_the_cancel(&s),
        }
        let (mut largest, mut tag) = (0, String::new());
        for n in 0..30 {
            tag = format!("fork-{n}-{}", "t".repeat(4 << 10));
            answer(&mut uas, status, &tag, reliable).await;
            s.h.advance(HOPS).await;
            if s.b2bua.active_calls() == 0 {
                break;
            }
            largest = largest.max(size(&held(&s)).1);
        }
        assert_eq!(s.b2bua.active_calls(), 0, "{status}: ended, its record {largest} bytes");
        assert!(largest as u64 > RECORD_CAP, "past the cap of a live call: {largest}");
        assert_eq!(s.b2bua.cdr_records().len(), 1, "{status}: one CDR");
        let _ = s.bob.drain().await;
        if status == 200 {
            answer(&mut uas, status, &tag, reliable).await;
            for method in ["ACK", "BYE"] {
                hears_under(&s, method, &tag).await;
            }
        }
        let _ = s.finish().await;
    }
}
