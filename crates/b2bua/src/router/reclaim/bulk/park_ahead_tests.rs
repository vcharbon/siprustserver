//! A copy of the initial INVITE of an undecided call reaching the router while
//! the bulk park has not reached that call yet: the call is parked ahead of
//! its batch, so the copy meets it parked and is left to its arming, as a
//! parked call's copy is. It is never admitted as a new call on the identity
//! of the record, and the armed call answers the caller.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::watch;

use crate::config::B2buaConfig;
use crate::decision::test_adapter::reject;
use crate::decision::ScriptedDecisionEngine;
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{
    answered, invite, node_probed, put_body, src, Node, NODE_SIP_ADDR,
};
use crate::router::ReplCommand;
use crate::store::PartitionRole;
use crate::turn_probe::{Hold, TurnMark, TurnProbe, TurnProbes};

const PRI: PartitionRole = PartitionRole::Primary;
const CID: &str = "undecided";
/// The calls whose `callRef` sorts before the undecided call's: two batches.
const AHEAD: usize = 256;

/// Holds the router loop's next turn once armed, until the test lets it go.
struct HoldTurn {
    armed: AtomicBool,
    go: watch::Receiver<bool>,
}

impl TurnProbe for HoldTurn {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn router_turn(&self, _node: &str) -> Option<Hold> {
        if !self.armed.swap(false, Ordering::SeqCst) {
            return None;
        }
        let mut go = self.go.clone();
        Some(Box::pin(async move {
            let _ = go.wait_for(|go| *go).await;
        }))
    }
}

/// Store the undecided call, and answered calls until `AHEAD` of them sort
/// before it; how many answered calls were stored.
async fn stored_partition(n: &Node, undecided: &call::Call) -> usize {
    put_body(&n.store, PRI, "w0", undecided).await;
    let (mut stored, mut ahead) = (0, 0);
    while ahead < AHEAD {
        let call = answered("w0", "w1", &format!("bulk-{stored}"));
        put_body(&n.store, PRI, "w0", &call).await;
        stored += 1;
        ahead += usize::from(call.call_ref < undecided.call_ref);
    }
    stored
}

/// The finals `caller` receives within half a second, whole.
async fn finals(caller: &dyn UdpEndpoint) -> Vec<String> {
    let mut finals = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, caller.recv()).await {
        let text = String::from_utf8_lossy(&p.raw).to_string();
        if !text.starts_with("SIP/2.0 1") {
            finals.push(text);
        }
    }
    finals
}

/// The caller's ACK of the non-2xx final `response` to its INVITE: the
/// INVITE's branch, the final's To (RFC 3261 §17.1.1.3).
fn ack_of(response: &str) -> Vec<u8> {
    let to = response.lines().find(|l| l.starts_with("To:")).expect("the final's To");
    format!(
        "ACK sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-{CID}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         {to}\r\n\
         Call-ID: {CID}@10.0.0.9\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The caller of an undecided call retransmits her INVITE as the restarted
/// node's reclaim starts, its gate closed: the copy reaches the router behind
/// the reclaim command, before the call's batch.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_undecided_calls_invite_before_its_batch_meets_it_parked() {
    let (go, held) = watch::channel(false);
    let hold = Arc::new(HoldTurn { armed: AtomicBool::new(false), go: held });
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let busy = ScriptedDecisionEngine::builder()
        .fallback(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            reject(486, "Busy Here")
        })
        .build();
    let net = SimulatedSignalingNetwork::new(1);
    let probes = TurnProbes::new(hold.clone());
    let n = node_probed(&net, "w0", Arc::new(busy), |_| {}, Vec::new(), probes).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    n.membership.set_conditions("w0", false, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let undecided = build_initial_call(&invite("w0", "w1", CID), src(), &config, &mut ids, 0);
    let answered_calls = stored_partition(&n, &undecided).await;
    let ctx = n.core.router_ctx();

    hold.armed.store(true, Ordering::SeqCst);
    n.core.fail_back_sender().expect("a wired node").send(ReplCommand::ReclaimAll).unwrap();
    sip_clock::testkit::settle().await;
    let copy = invite("w0", "w1", CID);
    caller.send_to(copy.image(), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(!ctx.state.contains(&undecided.call_ref), "the router is held on the reclaim");
    go.send(true).unwrap();

    let early = finals(caller.as_ref()).await;
    assert!(early.is_empty(), "nothing answers the copy while parked: {early:?}");
    assert!(ctx.state.is_parked(&undecided.call_ref), "parked, not armed");
    assert_eq!(ctx.state.active_count(), answered_calls + 1, "the partition is whole");
    let counts = crate::new_calls::NewCallCounts::compose(
        ctx.metrics.new_calls(),
        Default::default(),
        Default::default(),
    );
    assert_eq!(counts.total(), 0, "no copy is a new call");

    n.membership.set_conditions("w0", true, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(ctx.state.parked().is_empty(), "the open gate arms the partition");
    let finals = finals(caller.as_ref()).await;
    assert!(!finals.is_empty(), "a final reaches the caller");
    assert!(finals.iter().all(|f| f.starts_with("SIP/2.0 486")), "refused: {finals:?}");
    caller.send_to(&ack_of(&finals[0]), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the decision asked again once");
    n.core.release_all();
    tokio::time::sleep(Duration::from_secs(40)).await;
    let cdrs = n.cdr.snapshot().into_iter().filter(|c| c.call_ref == undecided.call_ref);
    assert_eq!(cdrs.count(), 1, "the undecided call's one CDR");
    assert_eq!(ctx.state.active_count(), 0, "no call is left");
    assert_eq!(ctx.state.lock_count(), 0, "no lock entry is left behind");
    assert_eq!(n.metrics.timer_live(), 0, "no timer is left behind");
}
