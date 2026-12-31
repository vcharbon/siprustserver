//! A request this stack sends again from its record passes the rewrite point
//! once: the copy that leaves again is the request as it left, the point's
//! edits included, changed only in its CSeq, its Via, after a target refresh
//! its Request-URI (ADR-0073, ADR-0075), and the lines of a session timer this
//! stack runs, written as it lands (ADR-0094). A request kept unsent and
//! sent first from its record passes the point on that send. A counting
//! point, which writes on each request it is handed one [`PASSED`] line more
//! than the request carries, shows each pass: a copy carrying two passed it
//! twice.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::rewrite::{Edit, Outbound, Rewrite};
use b2bua_harness::{hangup, settle_until, B2buaScene, B2buaSut, B2buaSutBuilder, B2BUA_PORT};
use call::features::{RelayFirst18xStrategy, SessionTimer, SessionTimers};
use scenario_harness::{Harness, ServerTxn, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::sniff;
use sip_net_testkit::{Fate, SendFate};

use crate::common::reinvite_retry::{request_pending, retry_of};
use crate::own_request_overtaken::probe;

/// The line the counting point writes.
const PASSED: &str = "X-Passed";

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The callee's answer, a later version of the early media the caller was
/// given (RFC 3264 §8): the promoted caller is re-INVITEd with it.
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The counting point: on each request, [`PASSED`] set to the lines it
/// carries and one more, numbered from 1.
fn counting(out: &Outbound<'_>) -> Rewrite {
    if out.sent.status.is_some() {
        return Rewrite { edits: Vec::new(), notes: Vec::new() };
    }
    let name = HeaderName::from(PASSED);
    let mut lines: Vec<String> = out
        .lines
        .iter()
        .filter(|h| name.matches(h.name.as_str()))
        .map(|h| h.value.as_str().to_string())
        .collect();
    lines.push((lines.len() + 1).to_string());
    Rewrite { edits: vec![Edit::set(PASSED, lines)], notes: Vec::new() }
}

/// The [`PASSED`] lines the request `txn` holds carries.
fn passed(txn: &ServerTxn) -> Vec<String> {
    txn.request().raw(HeaderName::from(PASSED)).map(str::to_string).collect()
}

/// A fabric that loses the first INFO the B2BUA sends; every other datagram
/// arrives.
fn first_info_lost() -> SendFate {
    let b2bua: SocketAddr = format!("127.0.0.1:{B2BUA_PORT}").parse().unwrap();
    let lost = AtomicBool::new(false);
    Arc::new(move |src, _dst, raw| {
        let info = src == b2bua && sniff::req_method(raw).as_deref() == Some("INFO");
        if info && !lost.swap(true, Ordering::Relaxed) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// The service's INFO, its first copy lost, is overtaken by the caller's
/// OPTIONS relayed after it; the callee refuses its retransmission 500
/// behind the later CSeq, and the INFO leaves again under the next one
/// carrying the one line the point wrote on its first leaving.
#[tokio::test(start_paused = true)]
async fn an_own_request_sent_again_behind_a_later_cseq_passes_the_point_once() {
    let h = Harness::with_transit_delay_and_send_fate(
        "rewrite-point-own-request-sent-again",
        SIMULATED_TRANSIT_DELAY_MS,
        first_info_lost(),
    );
    let s = B2buaScene::on_harness(h, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(vec![probe::service_def()]).tune(
            |c| {
                c.keepalive_interval_sec = 300;
                c.outbound_rewrite = Some(counting);
            },
        )
    })
    .await;
    let mut dialog = s.establish().await;
    dialog.send_request(InDialogMethod::Message).send().await.expect(200).await;
    let mut options = dialog.send_request(InDialogMethod::Options).send().await;
    let mut relayed = s.bob.receive("OPTIONS").await;
    let overtaker = relayed.request().cseq().seq();
    relayed.respond(200, "OK").await;
    options.expect(200).await;

    let mut info = s.bob.receive("INFO").await;
    assert!(info.request().cseq().seq() < overtaker, "the INFO arrives behind the OPTIONS");
    assert_eq!(passed(&info), ["1"], "the INFO passed the point once");
    info.respond(500, "Server Internal Error").await;

    let mut resent = s.bob.receive("INFO").await;
    assert_eq!(resent.request().cseq().seq(), overtaker + 1, "the INFO leaves again");
    assert_eq!(passed(&resent), ["1"], "the INFO sent again passed the point once");
    resent.respond(200, "OK").await;

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The resync re-INVITE an early-media promotion sends the caller, refused
/// 491, leaves again carrying the one line the point wrote on its first
/// leaving.
#[tokio::test(start_paused = true)]
async fn a_reinvite_sent_again_after_a_refusal_for_now_passes_the_point_once() {
    let s = B2buaScene::with_b2bua("rewrite-point-reinvite-retried", |bob_port| {
        B2buaSut::route_all_to_with_18x(
            "127.0.0.1",
            bob_port,
            RelayFirst18xStrategy::PromotePemTo200,
        )
        .tune(|c| c.outbound_rewrite = Some(counting))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    s.bob.receive("ACK").await;

    let mut resync = s.alice.receive("INVITE").await;
    assert_eq!(passed(&resync), ["1"], "the resync passed the point once");
    request_pending(&mut resync, &s.alice).await;
    let mut retry = retry_of(&resync, &s.alice).await;
    assert_eq!(passed(&retry), ["1"], "the resync sent again passed the point once");
    retry.respond(200, "OK").with_sdp(OFFER).await;
    s.alice.receive("ACK").await;

    hangup(&mut dialog, &s.bob).await;
    s.finish().await;
}

/// A stack that asks the callee, on `bob_port`, a session of 600 seconds.
fn timing_the_callee(bob_port: u16) -> B2buaSutBuilder {
    let decide = move |_: &_| {
        let mut route = route_to("127.0.0.1", bob_port);
        let callee = Some(SessionTimer { interval_sec: 600, min_se_sec: 90 });
        route.features.session_timers = Some(SessionTimers { caller: None, callee });
        NewCallResponse::Route(route)
    };
    B2buaSut::builder(Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build()))
}

/// The INVITE that dials the callee, refused 422 for its session interval,
/// leaves again carrying the one line the point wrote on its first leaving
/// (ADR-0094).
#[tokio::test(start_paused = true)]
async fn a_dialling_invite_sent_again_after_a_422_passes_the_point_once() {
    let s = B2buaScene::with_b2bua("rewrite-point-dialled-again", |bob_port| {
        timing_the_callee(bob_port).tune(|c| c.outbound_rewrite = Some(counting))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut first = s.bob.receive("INVITE").await;
    assert_eq!(passed(&first), ["1"], "the INVITE passed the point once");
    let refusal = first.respond(422, "Session Interval Too Small");
    refusal.with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    let mut second = s.bob.receive("INVITE").await;
    assert_eq!(passed(&second), ["1"], "the INVITE sent again passed the point once");
    second.respond(200, "OK").with_sdp(EARLY).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A deployment's edits of an INVITE: a line added, one changed, one taken out.
fn editing(out: &Outbound<'_>) -> Rewrite {
    if out.sent.method != "INVITE" || out.sent.status.is_some() {
        return Rewrite { edits: Vec::new(), notes: Vec::new() };
    }
    let stated = |name: &'static str, value: &str| Edit::set(name, vec![value.into()]);
    let edits = vec![
        stated("X-Trunk", "west"),
        stated("P-Asserted-Identity", "<sip:5551000@192.0.2.10>"),
        Edit::set("Subject", Vec::new()),
    ];
    Rewrite { edits, notes: Vec::new() }
}

/// What a deployment's rewrite did to the INVITE that dials the callee is on the
/// one a 422 draws: every line of the first in its place, but those that name the
/// second transaction and those of the session timer.
#[tokio::test(start_paused = true)]
async fn a_dialling_invite_sent_again_after_a_422_keeps_every_edit_of_the_point() {
    let s = B2buaScene::with_b2bua("rewrite-point-edits-dialled-again", |bob_port| {
        timing_the_callee(bob_port).tune(|c| c.outbound_rewrite = Some(editing))
    })
    .await;
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER).with_header("Subject", "a question");
    let invite = invite.with_header("P-Asserted-Identity", "<sip:alice@192.0.2.1>");
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut first = s.bob.receive("INVITE").await;
    let refusal = first.respond(422, "Session Interval Too Small");
    refusal.with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    let mut second = s.bob.receive("INVITE").await;
    let kept = |txn: &ServerTxn| -> Vec<(String, String)> {
        let numbered = ["Via", "CSeq", "Supported", "Session-Expires", "Min-SE"];
        let lines = txn.request().headers().iter();
        let lines = lines.filter(|line| !numbered.contains(&line.name.as_str()));
        lines.map(|line| (line.name.to_string(), line.value.to_string())).collect()
    };
    let lines = |txn: &ServerTxn, name: &'static str| -> Vec<String> {
        txn.request().raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(kept(&second), kept(&first));
    assert_eq!(second.request().body(), first.request().body());
    assert_eq!(lines(&second, "X-Trunk"), ["west"]);
    assert_eq!(lines(&second, "P-Asserted-Identity"), ["<sip:5551000@192.0.2.10>"]);
    assert_eq!(lines(&second, "Subject"), Vec::<String>::new());
    let asks = [lines(&first, "Session-Expires"), lines(&second, "Session-Expires")];
    assert_eq!(asks, [["600"], ["1200"]]);
    second.respond(200, "OK").with_sdp(EARLY).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// How long the fabric holds the caller's ACK to the stack's refusal of her
/// re-INVITE.
const ACK_HELD: Duration = Duration::from_millis(1_500);

/// Every ACK of `alice`'s but her first held [`ACK_HELD`] on the fabric.
fn her_refusal_acks_held(alice: &str) -> sip_net_testkit::SendDelay {
    let alice: SocketAddr = alice.parse().expect("an address");
    let first = AtomicU32::new(0);
    Arc::new(move |src, _dst, datagram| {
        if src != alice || !datagram.starts_with(b"ACK ") {
            return None;
        }
        let cseq = sniff::cseq_number(datagram)?;
        let first = match first.compare_exchange(0, cseq, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => cseq,
            Err(seen) => seen,
        };
        (cseq != first).then_some(ACK_HELD)
    })
}

/// The resync re-INVITE due while the stack's refusal of the caller's
/// re-INVITE awaits her ACK waits unsent (RFC 3261 §14.1): sent first from
/// its record once that ACK arrived, it passes the point on that send, and
/// its retry after her 491 carries that one line.
#[tokio::test(start_paused = true)]
async fn a_reinvite_kept_unsent_passes_the_point_on_its_first_send_and_once_only() {
    const ALICE: &str = "127.0.0.1:6896";
    let h = Harness::with_transit_delay_and_send_delay(
        "rewrite-point-reinvite-waited",
        1,
        her_refusal_acks_held(ALICE),
    );
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", "127.0.0.1:6897").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 6897, RelayFirst18xStrategy::PromotePemTo200)
            .tune(|c| {
                c.keepalive_interval_sec = 3_600;
                c.outbound_rewrite = Some(counting);
            })
            .start(&h, "b2bua", "127.0.0.1:6898")
            .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    reinvite.expect(491).await;
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;

    let mut resync = alice.receive("INVITE").await;
    assert_eq!(passed(&resync), ["1"], "the resync kept unsent passed the point on its first send");
    request_pending(&mut resync, &alice).await;
    let mut retry = retry_of(&resync, &alice).await;
    assert_eq!(passed(&retry), ["1"], "its retry passed the point once");
    retry.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;

    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
