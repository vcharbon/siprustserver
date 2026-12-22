//! A request that names no dialog of its leg (RFC 3261 §12.2.2) is refused 481
//! before any rule reads it, and is a message of the call all the same: it
//! counts toward the call's message cap, and the record that keeps it is held
//! to the record-size cap (ADR-0057). alice is non-compliant on purpose: on
//! her answered call she sends requests under To-tags nobody gave her. Each
//! draws the answer it is owed, and the one that crosses a cap draws it ahead
//! of the teardown, which BYEs both legs.

use std::time::Duration;

use b2bua::config::Cap;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::TerminationCause;
use scenario_harness::Dialog;
use sip_message::generators::InDialogMethod;
use sip_message::SipMessage;

use crate::common::unrun::{establish_keeping_answer, DialogIds};

/// The record-size cap of the scenes: several times an answered call's record.
const RECORD_CAP: u64 = 64 << 10;

/// The length of the tags nobody gave: a request and its 481 echo one each,
/// so three requests cross [`RECORD_CAP`].
const LONG_TAG: usize = 15_000;

/// The most refused requests a scene sends before it gives up on its cap.
const MOST_SENT: usize = 20;

/// The message cap of the scenes that cross it.
const MESSAGE_CAP: u64 = 10;

/// A call keeping the last `ring` messages of each leg on its record, under
/// the message cap of `messages` and [`RECORD_CAP`].
async fn scene(name: &str, ring: usize, messages: u64) -> B2buaScene {
    let s = B2buaScene::with_b2bua(name, move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(move |c| {
            c.cdr.message_ring = ring;
            c.max_messages_per_call = messages;
            c.caps.record_bytes = RECORD_CAP;
        })
    })
    .await;
    s.h.allow_violation(
        "mid-dialog-tags",
        "alice's requests under To-tags nobody gave are the deviation under test (§12.2.2)",
    );
    s
}

/// alice's `method` under the To-tag `tag`, which names no dialog: 481. It
/// spends nothing of her dialog's CSeq space (§12.2.1.1).
async fn refused(dialog: &mut Dialog, method: InDialogMethod, tag: &str) {
    let cseq = dialog.local_cseq();
    let mut foreign = dialog.send_request(method).with_to_tag(tag).send().await;
    dialog.set_local_cseq(cseq);
    foreign.expect(481).await;
}

/// Both legs are BYEd and the call is reaped with one CDR.
async fn both_legs_end(s: &B2buaScene) {
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    assert_eq!(s.b2bua.metrics().reaper_discharged_total(), 0, "the teardown ended the call");
}

/// The record-size cap ended the call, its CDR naming it, and no record past
/// it was written.
fn assert_the_record_cap_ended_it(s: &B2buaScene) {
    let m = s.b2bua.metrics();
    assert_eq!(m.cap_trips_of(Cap::RecordBytes), 1, "the record-size cap tripped once");
    assert!(m.cap_peak_of(Cap::RecordBytes) <= RECORD_CAP);
    let cdrs = s.b2bua.cdr_records();
    let reasons: Vec<_> = cdrs[0].events.iter().filter_map(|e| e.reason.as_deref()).collect();
    assert!(reasons.contains(&Cap::RecordBytes.cdr_reason()), "the CDR names it: {reasons:?}");
}

/// The message cap ended the call, and its CDR says so.
fn assert_the_message_cap_ended_it(s: &B2buaScene) {
    assert_eq!(s.b2bua.metrics().message_cap_terminated_total(), 1);
    let cause = s.b2bua.cdr_records()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::MessageCap));
}

/// The place on the recorded wire of the last datagram to alice that starts
/// with `line`.
fn last_to_alice(s: &B2buaScene, line: &str) -> usize {
    let entries = s.h.wire_entries();
    entries
        .iter()
        .rposition(|e| e.to == s.alice.addr() && e.raw.starts_with(line.as_bytes()))
        .unwrap_or_else(|| panic!("alice was sent {line}"))
}

/// Few and large: a BYE is held as an INFO is, since under a foreign tag it
/// ends no dialog.
#[tokio::test(start_paused = true)]
async fn refused_requests_under_long_tags_end_the_call_on_the_record_cap() {
    for method in [InDialogMethod::Info, InDialogMethod::Bye] {
        let s = scene("refused-long-tags", 32, 1_000).await;
        let mut dialog = s.establish().await;
        let tripped = || s.b2bua.metrics().cap_trips_of(Cap::RecordBytes) > 0;
        for n in 0..MOST_SENT {
            if tripped() {
                break;
            }
            refused(&mut dialog, method, &format!("{n}-{}", "t".repeat(LONG_TAG))).await;
        }
        assert!(tripped(), "{method:?}: the record-size cap tripped");
        both_legs_end(&s).await;
        assert_the_record_cap_ended_it(&s);
        assert!(
            last_to_alice(&s, "SIP/2.0 481") < last_to_alice(&s, "BYE "),
            "{method:?}: the last 481 left ahead of the teardown's BYE"
        );
        let _ = s.finish().await;
    }
}

/// Many and small, on a call that keeps its messages and on one that keeps
/// none: the request that crosses the cap is answered, then the call ends.
#[tokio::test(start_paused = true)]
async fn refused_requests_past_the_message_cap_end_the_call() {
    for ring in [32, 0] {
        let s = scene("refused-many", ring, MESSAGE_CAP).await;
        let mut dialog = s.establish().await;
        let ended = || s.b2bua.metrics().message_cap_terminated_total() > 0;
        for n in 0..MOST_SENT {
            if ended() {
                break;
            }
            refused(&mut dialog, InDialogMethod::Info, &format!("nobody-{n}")).await;
        }
        assert!(ended(), "ring {ring}: the message cap ended the call");
        both_legs_end(&s).await;
        assert_the_message_cap_ended_it(&s);
        assert!(
            last_to_alice(&s, "SIP/2.0 481") < last_to_alice(&s, "BYE "),
            "ring {ring}: the last 481 left ahead of the teardown's BYE"
        );
        let _ = s.finish().await;
    }
}

/// An ACK naming no dialog draws no response (§17.1.1.3), and a CANCEL
/// matching no transaction draws 481 (§9.2): each counts and is held as the
/// others are.
#[tokio::test(start_paused = true)]
async fn stray_acks_and_cancels_meet_the_record_cap() {
    for method in ["ACK", "CANCEL"] {
        let s = scene("refused-stray", 32, 1_000).await;
        s.h.allow_violation(
            "cancel-via-branch",
            "alice's CANCELs match no transaction: the deviation under test (§9.2)",
        );
        let (dialog, answer) = establish_keeping_answer(&s.alice, &s.bob, s.b2bua.addr).await;
        let tripped = || s.b2bua.metrics().cap_trips_of(Cap::RecordBytes) > 0;
        for n in 0..MOST_SENT {
            if tripped() {
                break;
            }
            let ids = DialogIds::of(&answer).under_to_tag(&format!("{n}-{}", "t".repeat(LONG_TAG)));
            let branch = format!("stray-{method}-{n}");
            let stray = match method {
                "ACK" => ids.ack_non_2xx(&s.alice, dialog.local_cseq(), &branch),
                _ => ids.cancel(&s.alice, dialog.local_cseq(), &branch),
            };
            s.alice.try_send_datagram(&stray, s.b2bua.addr).await.expect("it leaves");
            s.h.advance(Duration::from_millis(250)).await;
            if method == "CANCEL" {
                let first = s.alice.take_queued().await;
                let answered = matches!(&first, Some(SipMessage::Response(r)) if r.status() == 481);
                assert!(answered, "each CANCEL draws its 481, the last ahead of the BYE");
            }
        }
        assert!(tripped(), "{method}: the record-size cap tripped");
        both_legs_end(&s).await;
        assert_the_record_cap_ended_it(&s);
        let _ = s.finish().await;
    }
}
