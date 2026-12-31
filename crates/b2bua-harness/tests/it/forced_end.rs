//! A call going away that its peers keep busy past twice the messages of a
//! window ends there, and neither party is left in a call: the BYE it still
//! held for one of them leaves as it ends. A BYE waits behind the caller's ACK
//! of the 2xx (RFC 3261 §15), or behind the NOTIFY of a subscription whose
//! final has not come (RFC 6665 §4.2.2); a call that ends waits for neither.
//! The party that floods is the target: its OPTIONS outrun what it owes.

use std::time::Duration;

use b2bua::config::Cap;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{ClientInvite, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

/// The messages a live call takes in a window.
const MESSAGE_CAP: u64 = 12;

/// Past what a call going away takes, twice the cap.
const FLOOD: u64 = 2 * MESSAGE_CAP + 1;

/// Past every message on its way and short of a first retransmission.
const HOPS: Duration = Duration::from_millis(300);

/// The record-size cap of the scene that fills the record.
const RECORD_CAP: u64 = 64 << 10;

const CHARLIE_PORT: u16 = 6095;

/// A network a flood crosses well within the wait of a NOTIFY's answer.
fn harness(name: &str) -> Harness {
    Harness::with_transit_delay(name, 1)
}

/// The To-tag of the `n`th message that fills the record.
fn long_tag(n: u64) -> String {
    format!("{n}-{}", "t".repeat(15_000))
}

/// The call was forced to its end, under one CDR.
fn assert_forced(s: &B2buaScene) {
    assert_eq!(s.b2bua.active_calls(), 0, "ended past twice the cap");
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
}

/// bob answers and hangs up before alice's ACK, which she withholds: her BYE
/// waits for it. Her OPTIONS take the call past its end, and the BYE leaves.
#[tokio::test(start_paused = true)]
async fn a_caller_who_withholds_her_ack_takes_her_bye_as_the_call_is_forced_to_its_end() {
    let s = B2buaScene::on_harness(harness("forced-end-bye-behind-the-ack"), |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.max_messages_per_call = MESSAGE_CAP)
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut bob = uas.dialog();
    let mut hung_up = bob.bye().await;
    s.h.advance(HOPS).await;
    s.bob.receive("ACK").await;
    hung_up.expect(200).await;
    for _ in 0..FLOOD {
        if s.b2bua.active_calls() == 0 {
            break;
        }
        call.send_request(InDialogMethod::Options).send().await.expect(200).await;
    }
    assert_forced(&s);
    s.alice.receive("BYE").await.respond(200, "OK").await;
    call.ack().await;
    s.h.advance(HOPS).await;
    let _ = s.finish().await;
}

/// bob's transfer is allowed and he answers its first NOTIFY never; alice
/// hangs up, and his BYE waits behind that NOTIFY. His OPTIONS take the call
/// past its end, and the BYE leaves.
#[tokio::test(start_paused = true)]
async fn a_referrer_who_leaves_a_notify_unanswered_takes_his_bye_as_the_call_is_forced_to_its_end()
{
    let s = B2buaScene::on_harness(harness("forced-end-bye-behind-the-notify"), |bob_port| {
        B2buaSut::route_all_with_refer("127.0.0.1", bob_port)
            .tune(|c| c.max_messages_per_call = MESSAGE_CAP)
    })
    .await;
    let charlie =
        s.h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob = uas.dialog();

    let allowed = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CHARLIE_PORT}}}}}"#
    );
    let mut refer = bob
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{CHARLIE_PORT}>"))
        .with_header("X-Api-Call", &allowed)
        .send()
        .await;
    refer.expect(202).await;
    let mut notify = s.bob.receive("NOTIFY").await;
    let mut at_charlie = charlie.receive("INVITE").await;
    at_charlie.respond(180, "Ringing").await;

    alice.bye().await.expect(200).await;
    charlie.receive("CANCEL").await.respond(200, "OK").await;
    at_charlie.respond(487, "Request Terminated").await;
    charlie.receive("ACK").await;
    for _ in 0..FLOOD {
        if s.b2bua.active_calls() == 0 {
            break;
        }
        bob.send_request(InDialogMethod::Options).send().await.expect(200).await;
    }
    assert_forced(&s);
    s.bob.receive("BYE").await.respond(200, "OK").await;
    notify.respond(200, "OK").await;
    s.h.advance(HOPS).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let _ = s.finish().await;
}

/// alice withheld her ACK and filled the record past its cap, so the call was
/// torn down: bob's BYE left, hers waited for the ACK. A proxy that forked his
/// INVITE then answered under one long tag after another, past twice the cap:
/// the call was forced to its end, the last answer read by no call.
struct RecordFull {
    s: B2buaScene,
    call: ClientInvite,
    uas: ServerTxn,
    /// The To-tag of the last answer.
    last: String,
}

async fn record_full(name: &str) -> RecordFull {
    let s = B2buaScene::on_harness(harness(name), |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| {
            c.cdr.message_ring = 32;
            c.caps.record_bytes = RECORD_CAP;
        })
    })
    .await;
    let why = "alice's BYEs under To-tags nobody gave fill the record (§12.2.2)";
    s.h.allow_violation("mid-dialog-tags", why);
    let tripped = || s.b2bua.metrics().cap_trips_of(Cap::RecordBytes);
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    for n in 0..FLOOD {
        if tripped() > 0 {
            break;
        }
        let bye = call.send_request(InDialogMethod::Bye).with_to_tag(&long_tag(n));
        bye.send().await.expect(481).await;
    }
    s.bob.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!((tripped(), s.b2bua.active_calls()), (1, 1), "going away, her BYE held");

    let mut last = String::new();
    for n in 0..FLOOD {
        if s.b2bua.active_calls() == 0 {
            break;
        }
        last = long_tag(n);
        uas.respond(200, "OK").with_to_tag(&last).with_sdp(ANSWER_SDP).await;
        s.h.advance(HOPS).await;
    }
    assert_eq!(tripped(), 2, "past twice the cap");
    assert_forced(&s);
    RecordFull { s, call, uas, last }
}

/// Her BYE leaves as the call ends. bob, whose last answer draws no ACK, ends
/// its dialog 64·T1 later (§13.3.1.4).
#[tokio::test(start_paused = true)]
async fn a_call_torn_down_for_its_record_sends_the_bye_it_held_past_twice_the_cap() {
    let RecordFull { s, mut call, mut uas, last } = record_full("forced-end-record-cap").await;
    let why = "the answer that passed twice the cap is read by no call";
    s.h.waive(WaiverScope::rule("no-ack-to-dialog-creating-2xx", why).on_party("b2bua"));
    s.alice.receive("BYE").await.respond(200, "OK").await;
    call.ack().await;
    s.bob.drain_expecting(HOPS, &["BYE"]).await;
    s.h.advance(Duration::from_secs(32)).await;
    uas.adopt_to_tag(&last);
    uas.dialog().bye().await.expect(481).await;
    let _ = s.finish().await;
}

/// The next copy of the last answer is ACKed and BYEd (§13.3.1.4).
#[tokio::test(start_paused = true)]
async fn the_answer_that_ended_a_call_for_its_record_is_acked_and_byed_at_its_next_copy() {
    b2bua_harness::one_worker("an ended call's INVITE transaction is held by the process");
    let RecordFull { s, mut call, mut uas, last } = record_full("forced-end-last-fork").await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    call.ack().await;
    s.bob.drain_expecting(HOPS, &["BYE"]).await;
    uas.respond(200, "OK").with_to_tag(&last).with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    let _ = s.finish().await;
}
