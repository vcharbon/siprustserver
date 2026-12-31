use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::timers::TRYING_BOUND;
use sip_txn::TransactionConfig;
use tokio::sync::Notify;

use super::*;
use crate::dispatch::{DispatchBody, DispatchClass, Outcome, PerCallDispatcher};
use crate::metrics::{B2buaMetrics, RemovalClass};

const LAYER: &str = "127.0.0.1:5080";
const PEER: &str = "10.0.0.1:5060";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn bye(branch: &str) -> Vec<u8> {
    format!(
        "BYE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@10.0.0.1>;tag=a\r\n\
             To: <sip:bob@127.0.0.1>;tag=b\r\n\
             Call-ID: glare@unit\r\n\
             CSeq: 2 BYE\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// An INVITE from the peer: in the dialog `a`/`b` when `to_tag`, else
/// out of any dialog.
fn invite(branch: &str, to_tag: bool) -> Vec<u8> {
    let to_tag = if to_tag { ";tag=b" } else { "" };
    format!(
        "INVITE sip:b2bua@127.0.0.1:5080 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@10.0.0.1>;tag=a\r\n\
             To: <sip:bob@127.0.0.1>{to_tag}\r\n\
             Call-ID: glare@unit\r\n\
             CSeq: 3 INVITE\r\n\
             Contact: <sip:alice@10.0.0.1:5060>\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The responses `rig.peer` receives within `wait`.
async fn responses_at_peer(rig: &Rig, wait: u64) -> Vec<SipResponse> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait);
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, rig.peer.recv()).await {
        if let Ok(SipMessage::Response(r)) = CustomParser::new().parse(&p.raw) {
            out.push(r);
        }
    }
    out
}

fn statuses(responses: &[SipResponse]) -> Vec<u16> {
    responses.iter().map(SipResponse::status).collect()
}

/// The Retry-After seconds `resp` states.
fn retry_after(resp: &SipResponse) -> Option<u32> {
    resp.raw_text(HeaderName::from("Retry-After"))
        .next()
        .and_then(|v| v.as_str().trim().parse().ok())
}

struct Rig {
    txn: crate::router::wire::Wire,
    events: sip_txn::TransactionEvents,
    peer: Box<dyn UdpEndpoint>,
    dispatcher: PerCallDispatcher<DispatchBody>,
    metrics: B2buaMetrics,
    id_gen: Arc<IdGen>,
    refusals: Refusals,
    /// Whether an offered new INVITE stands for one the router's rungs
    /// admitted (else a copy of a call already here).
    admitted: bool,
}

async fn rig() -> Rig {
    let net = SimulatedSignalingNetwork::new(1);
    let ep = net.bind_udp(BindUdpOpts::new(addr(LAYER), 64)).await.unwrap();
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.unwrap();
    let id_gen = Arc::new(IdGen::seeded(7));
    let config = TransactionConfig::new(id_gen.clone());
    let (txn, events) = sip_txn::TransactionLayer::spawn(ep, Arc::new(CustomParser::new()), config);
    let txn = crate::router::wire::sealing_none(txn);
    let metrics = B2buaMetrics::new();
    let dispatcher = PerCallDispatcher::new(8, 64, 1024, metrics.clone());
    let refusals = Refusals::new(16, &id_gen);
    Rig { txn, events, peer, dispatcher, metrics, id_gen, refusals, admitted: true }
}

impl Rig {
    fn answer(&self) -> OwedAnswer<'_> {
        OwedAnswer {
            txn: &self.txn,
            id_gen: &self.id_gen,
            metrics: &self.metrics,
            refusals: &self.refusals,
            retry_after_base_sec: 5,
            retry_after_jitter_sec: 5,
            on_call: None,
        }
    }

    /// Offer `body` for the request `event` on call `c`, as the router does:
    /// a discard is paid what it owes.
    async fn offer(&self, event: &CallEvent, body: DispatchBody) {
        self.offer_matched((event, false), body).await;
    }

    /// [`offer`](Self::offer), the event with whether it is a response that
    /// matched its client transaction.
    async fn offer_matched(&self, (event, matched): (&CallEvent, bool), body: DispatchBody) {
        let class = DispatchClass::of(event, matched).expect("a classed event");
        let offer = self.dispatcher.offer("c", body, class);
        if let Outcome::Discarded(d) = offer.outcome {
            self.answer().render(event, d.why, d.owed, self.admitted).await;
        }
    }

    async fn drained(&self) {
        while self.dispatcher.queue_count() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// The next event the layer hands up within `wait`, as the router sees it.
async fn next_event(rig: &mut Rig, wait: u64) -> Option<CallEvent> {
    next_matched(rig, wait).await.map(|(event, _)| event)
}

/// [`next_event`], with whether it is a response that matched its client
/// transaction.
async fn next_matched(rig: &mut Rig, wait: u64) -> Option<(CallEvent, bool)> {
    tokio::time::timeout(Duration::from_millis(wait), rig.events.recv())
        .await
        .ok()
        .flatten()
        .and_then(|event| crate::router::txn_event::call_event(event, 0))
        .map(|(event, arrival)| (event, arrival.matched_client_txn))
}

/// Park a body on call `c` until the returned gate opens, with the call's
/// release of `class` queued behind it.
async fn park_with_release_of(rig: &Rig, class: RemovalClass) -> Arc<Notify> {
    let (gate, started) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (g, st) = (gate.clone(), started.clone());
    let body: DispatchBody = Box::pin(async move {
        st.notify_one();
        g.notified().await;
    });
    let _ = rig.dispatcher.offer("c", body, DispatchClass::Internal);
    started.notified().await;
    rig.dispatcher.release("c", class);
    gate
}

/// A re-INVITE from the peer, taken off the layer and offered behind the
/// release queued on call `c`, then the release drained.
async fn reinvite_behind_the_release(rig: &mut Rig, class: RemovalClass, branch: &str) {
    let gate = park_with_release_of(rig, class).await;
    rig.peer.send_to(&invite(branch, true), addr(LAYER)).await.unwrap();
    let event = next_event(rig, 100).await.expect("the INVITE reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    gate.notify_one();
    rig.drained().await;
    assert_eq!(rig.metrics.release_discards_total(), 1);
}

/// A peer's BYE that crosses the call's release lands behind it and is
/// discarded unrun: its transaction is forgotten, and the peer's
/// retransmission reaches the router again (where the call is gone and
/// the orphan path answers it).
#[tokio::test(start_paused = true)]
async fn a_bye_queued_behind_the_release_is_readmitted_on_its_retransmission() {
    let mut rig = rig().await;
    let gate = park_with_release_of(&rig, RemovalClass::Terminated).await;

    rig.peer.send_to(&bye("z9hG4bK-glare"), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the BYE reaches the router");
    let ran = Arc::new(AtomicBool::new(false));
    let r = ran.clone();
    rig.offer(&event, Box::pin(async move { r.store(true, Ordering::SeqCst) })).await;

    gate.notify_one();
    rig.drained().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!ran.load(Ordering::SeqCst), "the BYE's body never ran");
    assert_eq!(rig.metrics.release_discards_total(), 1);
    assert_eq!(rig.txn.metrics().unanswered_forgotten(), 1);

    rig.peer.send_to(&bye("z9hG4bK-glare"), addr(LAYER)).await.unwrap();
    assert!(
        next_event(&mut rig, 100).await.is_some(),
        "the retransmission is admitted afresh, not absorbed"
    );
}

/// A peer's re-INVITE that crosses the call's release lands behind it
/// and is discarded unrun. Nothing else will answer it, so the discard
/// does, before the transaction layer's own 100 (RFC 3261 §17.2.1): 481,
/// the dialog being gone (§12.2.2).
#[tokio::test(start_paused = true)]
async fn a_reinvite_queued_behind_the_release_is_answered_481() {
    let mut rig = rig().await;
    reinvite_behind_the_release(&mut rig, RemovalClass::Terminated, "z9hG4bK-reinv").await;
    let statuses = statuses(&responses_at_peer(&rig, 100).await);
    assert_eq!(statuses, vec![481]);
    assert_eq!(
        rig.metrics.invite_discard_answered_of_total(Discard::Released(RemovalClass::Terminated)),
        1
    );
}

/// Behind the shedding of a takeover copy the dialog lives on at the
/// call's primary: the re-INVITE is refused for now, 500 + Retry-After,
/// never 481 (which ends the dialog, RFC 3261 §14.1).
#[tokio::test(start_paused = true)]
async fn a_reinvite_queued_behind_a_self_release_is_answered_500_with_retry_after() {
    let mut rig = rig().await;
    reinvite_behind_the_release(&mut rig, RemovalClass::SelfRelease, "z9hG4bK-shed").await;
    let responses = responses_at_peer(&rig, 100).await;
    let statuses = statuses(&responses);
    assert_eq!(statuses, vec![500]);
    assert!(retry_after(&responses[0]).is_some_and(|s| s >= 1), "{:?}", responses[1]);
}

/// An orphan release looked no dialog up — on an acting backup the
/// primary may still serve it — so the re-INVITE is refused for now,
/// 500 + Retry-After; its retry meets the orphan path's own lookup.
#[tokio::test(start_paused = true)]
async fn a_reinvite_queued_behind_an_orphan_release_is_answered_500_with_retry_after() {
    let mut rig = rig().await;
    reinvite_behind_the_release(&mut rig, RemovalClass::Orphan, "z9hG4bK-orph").await;
    let responses = responses_at_peer(&rig, 100).await;
    assert_eq!(statuses(&responses), vec![500]);
    assert!(retry_after(&responses[0]).is_some_and(|s| s >= 1), "{:?}", responses[0]);
    let counts = crate::new_calls::NewCallCounts::compose(
        rig.metrics.new_calls(),
        Default::default(),
        Default::default(),
    );
    assert_eq!(counts.total(), 0, "a re-INVITE is no new call");
}

/// An out-of-dialog INVITE behind a release — a new attempt reusing the
/// released call's Call-ID and From-tag, or a copy of one — is never
/// discarded there: it owes nothing at its offer and runs once the
/// release is taken, on the call's next queue, whose turn answers it.
#[tokio::test(start_paused = true)]
async fn an_initial_invite_behind_the_release_waits_for_the_next_queue() {
    for admitted in [true, false] {
        let mut rig = rig().await;
        rig.admitted = admitted;
        let gate = park_with_release_of(&rig, RemovalClass::Terminated).await;
        rig.peer.send_to(&invite("z9hG4bK-anew", false), addr(LAYER)).await.unwrap();
        let event = next_event(&mut rig, 100).await.expect("the INVITE reaches the router");
        let removals_at_run = Arc::new(std::sync::Mutex::new(None));
        let (at_run, metrics) = (removals_at_run.clone(), rig.metrics.clone());
        let body: DispatchBody = Box::pin(async move {
            *at_run.lock().unwrap() = Some(metrics.removals_total());
        });
        rig.offer(&event, body).await;
        gate.notify_one();
        let statuses = statuses(&responses_at_peer(&rig, TRYING_BOUND + 50).await);
        assert_eq!(statuses, vec![100], "nothing owed at the offer; admitted={admitted}");
        assert_eq!(*removals_at_run.lock().unwrap(), Some(1), "it ran after the release");
        let counts = crate::new_calls::NewCallCounts::compose(
            rig.metrics.new_calls(),
            Default::default(),
            Default::default(),
        );
        assert_eq!(counts.total() + counts.refused_copies(), 0, "its turn counts it");
        assert_eq!(rig.metrics.release_discards_total(), 0);
        rig.dispatcher.release("c", RemovalClass::Orphan);
        rig.drained().await;
    }
}

/// A queued INVITE owes nothing at its offer: once its body runs, the
/// body owns the answer.
#[tokio::test(start_paused = true)]
async fn an_invite_whose_body_ran_is_not_answered_by_the_discard_path() {
    let mut rig = rig().await;
    rig.peer.send_to(&invite("z9hG4bK-ran-inv", true), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the INVITE reaches the router");
    let done = Arc::new(Notify::new());
    let d = done.clone();
    rig.offer(&event, Box::pin(async move { d.notify_one() })).await;
    done.notified().await;
    let statuses = statuses(&responses_at_peer(&rig, TRYING_BOUND + 50).await);
    assert_eq!(statuses, vec![100], "only the layer's 100 Trying, at its bound");
    assert_eq!(rig.metrics.invite_discard_answered_total(), 0);
}

/// A call past its lifetime cap refuses a BYE and every retransmission
/// of it, so the refusal answers it: 200 through its transaction (the
/// dialog still exists, RFC 3261 §15.1.2), which absorbs the
/// retransmission.
#[tokio::test(start_paused = true)]
async fn a_bye_refused_past_the_lifetime_cap_is_answered_200_through_its_transaction() {
    let mut rig = rig().await;
    rig.dispatcher = PerCallDispatcher::new(8, 64, 1024, rig.metrics.clone()).with_lifetime_cap(1);
    let gate = park_with_capped_offer(&rig).await;
    rig.peer.send_to(&bye("z9hG4bK-capped"), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the BYE reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    assert_eq!(rig.metrics.capped_refusals_total(), 1);

    assert_eq!(statuses(&responses_at_peer(&rig, 100).await), vec![200]);
    assert_eq!(rig.metrics.capped_request_answered_total(), 1);
    assert_eq!(rig.txn.metrics().unanswered_forgotten(), 0);
    rig.peer.send_to(&bye("z9hG4bK-capped"), addr(LAYER)).await.unwrap();
    assert!(next_event(&mut rig, 100).await.is_none(), "the transaction absorbs it");
    assert_eq!(statuses(&responses_at_peer(&rig, 100).await), vec![200], "and re-sends its 200");
    gate.notify_one();
}

/// Park a counted body on call `c` — the one offer a lifetime cap of 1
/// allows — until the returned gate opens.
async fn park_with_capped_offer(rig: &Rig) -> Arc<Notify> {
    park_on(rig, "c").await
}

/// Park a counted body on `call_ref` until the returned gate opens.
async fn park_on(rig: &Rig, call_ref: &str) -> Arc<Notify> {
    let (gate, started) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (g, st) = (gate.clone(), started.clone());
    let body: DispatchBody = Box::pin(async move {
        st.notify_one();
        g.notified().await;
    });
    let _ = rig.dispatcher.offer(call_ref, body, DispatchClass::OtherRequest);
    started.notified().await;
    gate
}

/// A CANCEL matching no transaction here reaches the router; refused
/// past the call's lifetime cap, it is answered 481 statelessly
/// (RFC 3261 §9.2), as the router answers a stray CANCEL.
#[tokio::test(start_paused = true)]
async fn a_stray_cancel_refused_past_the_lifetime_cap_is_answered_481() {
    let mut rig = rig().await;
    rig.dispatcher = PerCallDispatcher::new(8, 64, 1024, rig.metrics.clone()).with_lifetime_cap(1);
    let gate = park_with_capped_offer(&rig).await;
    let cancel = String::from_utf8(bye("z9hG4bK-stray")).unwrap().replace("BYE", "CANCEL");
    rig.peer.send_to(cancel.as_bytes(), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the CANCEL reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    assert_eq!(statuses(&responses_at_peer(&rig, 100).await), vec![481]);
    gate.notify_one();
}

/// A re-INVITE finding its call's queue full is refused for now, the
/// dialog living on: 500 + Retry-After (RFC 3261 §14.2), counted.
#[tokio::test(start_paused = true)]
async fn a_reinvite_at_a_full_queue_is_answered_500_with_retry_after() {
    let mut rig = rig().await;
    rig.dispatcher = PerCallDispatcher::new(8, 1, 1024, rig.metrics.clone());
    let gate = park_on(&rig, "c").await;
    let filler: DispatchBody = Box::pin(async {});
    let _ = rig.dispatcher.offer("c", filler, DispatchClass::OtherRequest);
    rig.peer.send_to(&invite("z9hG4bK-full", true), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the INVITE reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    let responses = responses_at_peer(&rig, 100).await;
    assert_eq!(statuses(&responses), vec![500]);
    assert!(retry_after(&responses[0]).is_some_and(|s| s >= 1), "{:?}", responses[0]);
    assert_eq!(rig.metrics.invite_discard_answered_of_total(Discard::QueueFull), 1);
    gate.notify_one();
}

/// A re-INVITE for a call with no queue at the global cap is refused for
/// now: 500 + Retry-After, counted.
#[tokio::test(start_paused = true)]
async fn a_reinvite_at_the_global_cap_is_answered_500_with_retry_after() {
    let mut rig = rig().await;
    rig.dispatcher = PerCallDispatcher::new(8, 8, 1, rig.metrics.clone());
    let gate = park_on(&rig, "other").await;
    rig.peer.send_to(&invite("z9hG4bK-cap", true), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the INVITE reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    let responses = responses_at_peer(&rig, 100).await;
    assert_eq!(statuses(&responses), vec![500]);
    assert!(retry_after(&responses[0]).is_some_and(|s| s >= 1), "{:?}", responses[0]);
    assert_eq!(rig.metrics.invite_discard_answered_of_total(Discard::AtCap), 1);
    assert_eq!(rig.metrics.cap_drops_total(), 1);
    gate.notify_one();
}

/// A request out of any dialog refused past the call's lifetime cap is
/// answered 481 with a To-tag minted for it (RFC 3261 §8.2.6.2).
#[tokio::test(start_paused = true)]
async fn an_out_of_dialog_request_refused_past_the_lifetime_cap_is_answered_481_with_a_tag() {
    let mut rig = rig().await;
    rig.dispatcher = PerCallDispatcher::new(8, 64, 1024, rig.metrics.clone()).with_lifetime_cap(1);
    let gate = park_with_capped_offer(&rig).await;
    let info = String::from_utf8(bye("z9hG4bK-ood"))
        .unwrap()
        .replace("BYE", "INFO")
        .replace("<sip:bob@127.0.0.1>;tag=b", "<sip:bob@127.0.0.1>");
    rig.peer.send_to(info.as_bytes(), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the INFO reaches the router");
    rig.offer(&event, Box::pin(async {})).await;
    let responses = responses_at_peer(&rig, 100).await;
    assert_eq!(statuses(&responses), vec![481]);
    assert!(responses[0].to().tag().is_some_and(|t| !t.is_empty()), "{:?}", responses[0]);
    assert_eq!(rig.metrics.capped_request_answered_total(), 1);
    gate.notify_one();
}

/// An ACK draws no response: it is owed nothing wherever it is
/// discarded.
#[tokio::test(start_paused = true)]
async fn an_ack_is_owed_nothing() {
    let mut rig = rig().await;
    let ack = String::from_utf8(bye("z9hG4bK-ack")).unwrap().replace("BYE", "ACK");
    rig.peer.send_to(ack.as_bytes(), addr(LAYER)).await.unwrap();
    let event = next_event(&mut rig, 100).await.expect("the ACK reaches the router");
    let row = DispatchClass::of(&event, false).expect("classed").row();
    assert_eq!((row.unrun, row.ended, row.capped), (Owed::Nothing, Owed::Nothing, Owed::Nothing));
}

/// The INVITE this node sent the peer for call `c`, on `branch`.
fn dialled(branch: &str) -> SipRequest {
    let raw = format!(
        "INVITE sip:bob@10.0.0.1:5060 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5080;branch={branch};cr=c;lg=b-1\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@127.0.0.1>;tag=ours\r\n\
             To: <sip:bob@10.0.0.1>\r\n\
             Call-ID: dialled@unit\r\n\
             CSeq: 1 INVITE\r\n\
             Contact: <sip:b2bua@127.0.0.1:5080>\r\n\
             Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("parses") {
        SipMessage::Request(invite) => invite,
        SipMessage::Response(_) => unreachable!("an INVITE"),
    }
}

/// The 200 of the peer's fork `tag` to [`dialled`] on `branch`.
fn answered(branch: &str, tag: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5080;branch={branch};cr=c;lg=b-1\r\n\
             From: <sip:alice@127.0.0.1>;tag=ours\r\n\
             To: <sip:bob@10.0.0.1>;tag={tag}\r\n\
             Call-ID: dialled@unit\r\n\
             CSeq: 1 INVITE\r\n\
             Contact: <sip:bob@10.0.0.1:5060>\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The methods and To-tags of the requests `rig.peer` receives within `wait`.
async fn requests_at_peer(rig: &Rig, wait: u64) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait);
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, rig.peer.recv()).await {
        if let Ok(SipMessage::Request(r)) = CustomParser::new().parse(&p.raw) {
            let tag = r.to().tag().unwrap_or_default().to_string();
            out.push((r.method().as_str().to_string(), tag));
        }
    }
    out
}

/// What the peer receives once the 200 of the last of `forks`, handed up while
/// the call held its INVITE, is offered behind the call's release.
async fn sent_for_the_last_fork_behind_the_release(
    forks: &[&str],
    release: RemovalClass,
) -> Vec<(String, String)> {
    const BRANCH: &str = "z9hG4bK-dialled";
    let mut rig = rig().await;
    rig.txn.send_request(dialled(BRANCH), addr(PEER), call::TxnKind::Invite).await.unwrap();
    let mut last = None;
    for fork in forks {
        rig.peer.send_to(&answered(BRANCH, fork), addr(LAYER)).await.unwrap();
        last = next_matched(&mut rig, 100).await;
    }
    let (last, matched) = last.expect("the last fork's 2xx reaches the router");
    requests_at_peer(&rig, 10).await;

    rig.txn.cancel_txns_for_call("c").await.unwrap();
    let gate = park_with_release_of(&rig, release).await;
    rig.offer_matched((&last, matched), Box::pin(async {})).await;
    gate.notify_one();
    rig.drained().await;
    requests_at_peer(&rig, 100).await
}

/// The ACK and the BYE of the dialog of the peer's fork `tag`.
fn ack_and_bye(tag: &str) -> [(String, String); 2] {
    ["ACK", "BYE"].map(|method| (method.to_string(), tag.to_string()))
}

/// A second fork's 2xx the layer handed up while the call held its INVITE,
/// offered behind the call's release: it is ACKed and its dialog BYEd
/// (RFC 3261 §13.2.2.4), as one arriving after the release is.
#[tokio::test(start_paused = true)]
async fn a_forks_2xx_queued_behind_the_release_is_acked_and_byed() {
    let sent =
        sent_for_the_last_fork_behind_the_release(&["first", "second"], RemovalClass::Terminated)
            .await;
    assert_eq!(sent, ack_and_bye("second"), "the second fork is ACKed and BYEd");
}

/// So is the INVITE's first 2xx, its client transaction's outcome.
#[tokio::test(start_paused = true)]
async fn a_first_2xx_queued_behind_the_release_is_acked_and_byed() {
    let sent = sent_for_the_last_fork_behind_the_release(&["only"], RemovalClass::Terminated).await;
    assert_eq!(sent, ack_and_bye("only"), "the answer is ACKed and BYEd");
}

/// So is one behind the release of a queue its call had already left: a late
/// message of the ended call opened it, and its turn found no call.
#[tokio::test(start_paused = true)]
async fn a_forks_2xx_queued_behind_a_turn_with_no_call_is_acked_and_byed() {
    let forks = ["first", "second"];
    let sent = sent_for_the_last_fork_behind_the_release(&forks, RemovalClass::Orphan).await;
    assert_eq!(sent, ack_and_bye("second"), "the second fork is ACKed and BYEd");
}
