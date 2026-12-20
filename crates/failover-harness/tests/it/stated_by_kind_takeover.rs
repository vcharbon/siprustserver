//! **Statements and advertisements by message kind across a takeover.** The
//! decision states `X-Stage` by kind: one value for the 1xx toward the
//! originator, another for the 200 to her INVITE; and it declares a
//! `Supported` and an `Accept` for the 2xx to her INVITE. The serving node
//! relays the 180 and dies while the callee rings; the callee's 200 reaches
//! the survivor, which takes the call over from its replica and relays it.
//! Both ride the record, so the survivor's 200 carries the 200's value and the
//! declared lists in place of the callee's, and the 180 the 1xx's value and
//! the callee's `Supported`.
//!
//! ```text
//!   alice ─INVITE─▶ primary ─INVITE─▶ bob
//!   alice ◀─180 (X-Stage: early)─ primary ◀─180─ bob      (replicated)
//!               ✗ primary killed, read dead ✗
//!   alice ◀─200 (X-Stage: answer, Supported: replaces)─ SURVIVOR ◀─200─ bob
//! ```
//!
//! Beyond the failover sweep: the decision's entries by kind replicate with the call.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{HeaderUpdate, NewCallResponse, ScriptedDecisionEngine};
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, KindStatement,
    StatedHeaders,
};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use failover_harness::{worker_ordinals, FailoverHarness, ProxySut, ReplicatedB2buaSut};
use sip_message::header::HeaderName;
use sip_message::SipResponse;

use crate::inflight_resend::{
    assert_taken_over_once, kill_serving_node, reboot_and_reclaim, settle_to_one_cdr, split_mut,
    survivor_of, synchronized_call_ref, REPLICATE,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PROXY: &str = "127.0.0.1:5080";
const B1: &str = "127.0.0.1:5091";
const B2: &str = "127.0.0.1:5092";

/// `X-Stage: early` on the 1xx and `X-Stage: answer` on the 200 sent toward
/// the originator in answer to her INVITE.
fn staged() -> StatedHeaders {
    let toward_her = |statuses: Statuses, line: &str| KindStatement {
        kind: MessageKind::Response { to: RequestKind::DialogCreatingInvite, statuses },
        toward: Some(Face::Originator),
        headers: [("X-Stage".to_string(), HeaderUpdate::line(line))].into(),
    };
    StatedHeaders {
        by_kind: vec![
            toward_her(Statuses::Class(1), "early"),
            toward_her(Statuses::Code(200), "answer"),
        ],
        ..StatedHeaders::default()
    }
}

/// What the callee advertises on its own messages.
const PEER_SUPPORTED: &str = "gruu";
/// The `Supported` declared for the 2xx to the originator's INVITE.
const ANSWERED_SUPPORTED: &str = "replaces";

/// `Supported: replaces` and `Accept: application/sdp` on the 2xx sent toward
/// the originator in answer to her INVITE.
fn advertised_on_the_answer() -> AdvertiseCapabilitiesFeature {
    let tokens = |t: &str| Some(vec![t.to_string()]);
    AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![KindAdvertisement {
            kind: MessageKind::Response {
                to: RequestKind::DialogCreatingInvite,
                statuses: Statuses::Class(2),
            },
            toward: Face::Originator,
            set: AdvertisedCapabilities {
                allow: None,
                supported: tokens(ANSWERED_SUPPORTED),
                accept: tokens("application/sdp"),
            },
        }],
    }
}

/// The proxy plus both workers, every route stating [`staged`] and declaring
/// [`advertised_on_the_answer`].
async fn bring_up_staged(
    fh: &mut FailoverHarness,
) -> (ProxySut, ReplicatedB2buaSut, ReplicatedB2buaSut) {
    let engine = || -> Arc<dyn b2bua::decision::CallDecisionEngine> {
        Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(|_| {
                    let mut r = b2bua::decision::test_adapter::route_to("127.0.0.1", 5070);
                    r.features.stated_headers = Some(staged());
                    r.features.advertise_capabilities = Some(advertised_on_the_answer());
                    NewCallResponse::Route(r)
                })
                .build(),
        )
    };
    let proxy =
        fh.spawn_proxy(PROXY, &[("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())]).await;
    let noop = || Arc::new(b2bua::limiter::NoopLimiter);
    let dest = ("127.0.0.1", 5070);
    let outbound = ("127.0.0.1", 5080);
    let w_b1 =
        fh.spawn_worker_limited("b1", "b1", B1, &["b2"], dest, outbound, engine(), noop()).await;
    let w_b2 =
        fh.spawn_worker_limited("b2", "b2", B2, &["b1"], dest, outbound, engine(), noop()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(w_b1.is_ready() && w_b2.is_ready(), "both workers ready at steady state");
    (proxy, w_b1, w_b2)
}

fn lines(resp: &SipResponse, name: HeaderName) -> Vec<String> {
    resp.raw(name).map(str::to_string).collect()
}

fn stage(resp: &SipResponse) -> Vec<String> {
    lines(resp, HeaderName::from("X-Stage"))
}

#[tokio::test(start_paused = true)]
async fn the_survivors_200_carries_the_statement_and_the_advertisement_its_kind_names() {
    let mut fh = FailoverHarness::new("stated-by-kind-takeover", &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_staged(&mut fh).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak) = worker_ordinals(uas.request());
    uas.respond(180, "Ringing").with_header("Supported", PEER_SUPPORTED).await;
    let ringing = call.expect(180).await;
    assert_eq!(stage(&ringing), ["early"], "the serving node's 180");
    assert_eq!(lines(&ringing, HeaderName::Supported), [PEER_SUPPORTED], "the serving node's 180");
    fh.advance(REPLICATE).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated_before = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;

    uas.respond(200, "OK")
        .with_header("Supported", PEER_SUPPORTED)
        .with_header("Accept", "text/plain")
        .with_sdp(ANSWER)
        .await;
    let answered = call.expect(200).await;
    assert_eq!(stage(&answered), ["answer"], "the survivor's 200");
    assert_eq!(lines(&answered, HeaderName::Supported), [ANSWERED_SUPPORTED], "the survivor's 200");
    assert_eq!(lines(&answered, HeaderName::Accept), ["application/sdp"], "the survivor's 200");
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(200)).await;
    assert_taken_over_once(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before);

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(60)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}
