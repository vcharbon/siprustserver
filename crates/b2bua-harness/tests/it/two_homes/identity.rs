//! Initial INVITEs a party of the south network sends the south home under
//! the Call-ID and From-tag of alice's live call, which no leg on the south
//! home holds: each is refused 500 as an identity in use, from the south
//! home, and acts on nothing of the call. It refreshes no liveness the reaper
//! reads, spends nothing of the call's lifetime cap and passes no rewrite
//! point (RFC 3261 §8.2.2.2, ADR-0080).

use std::time::Duration;

use scenario_harness::Harness;
use sip_message::{SipMessage, SipResponse};

use super::wrong_home::{answered, hang_up, routes, waive_writing, Stated};
use super::{TwoHomes, ANOTHERS_IDENTITY, SOUTH};

fn unnamed(scenario: &str) -> Harness {
    Harness::of_unnamed_peers(scenario, ANOTHERS_IDENTITY)
}

/// The statuses of the finals queued at carol, each ACKed on its INVITE's
/// branch `branch_of(cseq)` to `target`; a request queued there fails the
/// test.
async fn finals_acked(
    run: &TwoHomes,
    stated: &Stated,
    target: &str,
    branch_of: &dyn Fn(u32) -> String,
) -> Vec<u16> {
    let south = run.sut.home_addr(SOUTH);
    let mut finals: Vec<SipResponse> = Vec::new();
    while let Some(message) = run.carol.take_queued().await {
        match message {
            SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
            SipMessage::Response(_) => {}
            SipMessage::Request(req) => panic!("carol got a {} request", req.method()),
        }
    }
    for answer in &finals {
        let ack = stated.ack_of(target, &run.carol, answer, &branch_of(answer.cseq().seq()));
        run.carol.try_send_datagram(&ack, south).await.expect("carol's ACK leaves");
    }
    finals.iter().map(SipResponse::status).collect()
}

/// The Request-URI of carol's INVITEs: bob, at the south home.
fn target(run: &TwoHomes) -> String {
    format!("sip:bob@{}", run.sut.home_addr(SOUTH))
}

/// The reaper ends a call whose parties went silent one idle window after
/// their last message (ADR-0020). carol's INVITEs under alice's identity, on
/// the south home every 20 s, refresh nothing: the call is reaped at the
/// sweep that would reap it without them.
#[tokio::test(start_paused = true)]
async fn invites_under_a_live_calls_identity_on_the_other_home_keep_no_idle_call_alive() {
    let run = TwoHomes::start_on(unnamed("two-homes-identity-idle"), routes, |sut| {
        sut.tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_idle_max_sec = 60;
            c.reaper_sweep_interval_sec = 30;
        })
    })
    .await;
    waive_writing(&run, "carol");
    let (stated, _dialog) = answered(&run).await;
    let (south, target) = (run.sut.home_addr(SOUTH), target(&run));
    let branch_of = |cseq: u32| format!("identity-idle-{cseq}");
    let mut statuses = Vec::new();
    for cseq in 1..=4 {
        run.h.advance(Duration::from_secs(20)).await;
        let invite = stated.initial_invite(&target, &run.carol, cseq, &branch_of(cseq));
        run.carol.try_send_datagram(&invite, south).await.expect("carol's INVITE leaves");
        run.h.advance(Duration::from_millis(500)).await;
        statuses.extend(finals_acked(&run, &stated, &target, &branch_of).await);
    }
    run.h.advance(Duration::from_secs(15)).await;
    let reaped = run.sut.cdr_records();
    assert_eq!(reaped.len(), 1, "the call is reaped at the sweep 60 s past its last message");
    let reasons = reaped[0].events.iter().filter_map(|e| e.reason.as_deref()).collect::<Vec<_>>();
    assert!(reasons.contains(&"reaper-stale"), "the CDR names the reap: {reasons:?}");
    assert_eq!(statuses, vec![500; 4], "each is refused as an identity in use");
    run.finish().await;
}

/// carol sends the south home 30 INVITEs under alice's identity, past the
/// call's lifetime cap of 20 messages: none is offered to the call, which
/// the cap never ends, and none reaches bob; alice hangs up.
#[tokio::test(start_paused = true)]
async fn invites_under_a_live_calls_identity_on_the_other_home_spend_nothing_of_its_cap() {
    let run = TwoHomes::start_on(unnamed("two-homes-identity-cap"), routes, |sut| {
        sut.tune(|c| {
            c.max_messages_per_call_lifetime = 20;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await;
    waive_writing(&run, "carol");
    let (stated, mut dialog) = answered(&run).await;
    let (south, target) = (run.sut.home_addr(SOUTH), target(&run));
    let branch_of = |cseq: u32| format!("identity-cap-{cseq}");
    for cseq in 1..=30 {
        let invite = stated.initial_invite(&target, &run.carol, cseq, &branch_of(cseq));
        run.carol.try_send_datagram(&invite, south).await.expect("carol's INVITE leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    let statuses = finals_acked(&run, &stated, &target, &branch_of).await;
    assert_eq!(run.sut.metrics().message_cap_lifetime_crossed_total(), 0, "the cap is not crossed");
    assert!(run.bob.take_queued().await.is_none(), "nothing reaches bob");
    assert_eq!(statuses, vec![500; 30], "each is refused as an identity in use");
    run.h.advance(Duration::from_millis(500)).await;
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// A rewrite point that writes on each message it is handed the leg of the
/// call it was handed it for.
fn naming_point(out: &b2bua::rewrite::Outbound<'_>) -> b2bua::rewrite::Rewrite {
    let line = format!("leg={}", out.leg.leg_id);
    b2bua::rewrite::Rewrite {
        edits: vec![b2bua::rewrite::Edit::set("X-Handed", vec![line])],
        notes: Vec::new(),
    }
}

/// carol's INVITE under alice's identity on the south home is refused bare:
/// the 500 passes no rewrite point, so nothing of alice's call on the north
/// home is handed to the embedder for a message to the south network.
#[tokio::test(start_paused = true)]
async fn an_identity_refused_on_the_other_home_passes_no_rewrite_point() {
    let run = TwoHomes::start_on(unnamed("two-homes-identity-bare"), routes, |sut| {
        sut.tune(|c| c.outbound_rewrite = Some(naming_point))
    })
    .await;
    waive_writing(&run, "carol");
    let (stated, mut dialog) = answered(&run).await;
    let (south, target) = (run.sut.home_addr(SOUTH), target(&run));
    let invite = stated.initial_invite(&target, &run.carol, 7, "identity-bare-7");
    run.carol.try_send_datagram(&invite, south).await.expect("carol's INVITE leaves");
    run.h.advance(Duration::from_millis(500)).await;
    let mut finals: Vec<SipResponse> = Vec::new();
    while let Some(message) = run.carol.take_queued().await {
        match message {
            SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
            SipMessage::Response(_) => {}
            SipMessage::Request(req) => panic!("carol got a {} request", req.method()),
        }
    }
    assert_eq!(finals.iter().map(SipResponse::status).collect::<Vec<_>>(), vec![500]);
    let handed = b2bua_harness::stated_by_response(&finals[0], "X-Handed");
    assert_eq!(handed, None, "the refusal passes no rewrite point");
    let retry = b2bua_harness::stated_by_response(&finals[0], "Retry-After");
    assert_eq!(retry, None, "the refusal is the bare 500");
    let ack = stated.ack_of(&target, &run.carol, &finals[0], "identity-bare-7");
    run.carol.try_send_datagram(&ack, south).await.expect("carol's ACK leaves");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}
