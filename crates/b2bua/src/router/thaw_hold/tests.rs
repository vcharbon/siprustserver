//! The hold beside the fence it reads: what it gives, in which order, and what
//! it refuses once a call's share is full and no other call may move.

use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::{ThawHold, CALL_HELD_MAX, PERMITS_PER_MOVE};
use crate::repl::{ThawBounds, ThawFence};
use crate::router::test_support::{answered, caller_bye, node_on, src, Node, NODE_SIP_ADDR};
use crate::router::txn_event::Arrival;
use crate::store::CallTopology;

/// `w0`, which stood still past the freeze bound, and a hold of the test's.
struct Scene {
    net: SimulatedSignalingNetwork,
    n: Node,
    hold: ThawHold,
}

impl Scene {
    /// One call may move at a time.
    async fn new() -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let n =
            node_on(&net, "w0", |c| c.event_dispatch_concurrency = PERMITS_PER_MOVE, Vec::new())
                .await;
        let fence = n.core.router_ctx().thaw.as_ref().expect("a replicating node");
        for backup in ["w1", "w2"] {
            let opened = fence.stream_opening(backup);
            fence.caught_up(backup, opened);
        }
        fence.router_woke(ThawBounds::default().freeze_gap + Duration::from_millis(1));
        Self { net, n, hold: ThawHold::default() }
    }

    fn fence(&self) -> &ThawFence {
        self.n.core.router_ctx().thaw.as_ref().expect("a replicating node")
    }

    /// `backup` answers its catch-up.
    fn answers(&self, backup: &str) {
        self.fence().caught_up(backup, self.fence().asked(backup));
    }

    fn call(&self, backup: &str, cid: &str) -> call::Call {
        let call = answered("w0", backup, cid);
        let topology = CallTopology::new("w0", backup, 1, 0);
        self.n.core.router_ctx().state.create(call.clone(), Some(topology));
        call
    }

    /// Whether the hold took the event `nth` of `call`.
    fn takes(&mut self, call: &call::Call, nth: usize) -> bool {
        let mut event = Some(raised(&call.call_ref, nth));
        let refused = self.hold.take(self.n.core.router_ctx(), &mut event, &Arrival::default());
        assert!(refused.is_none(), "the node's own work is never refused");
        event.is_none()
    }

    /// The next event the hold gives, by its call and its number.
    fn gives(&mut self) -> Option<(String, usize)> {
        let fence = self.n.core.router_ctx().thaw.as_ref().expect("a replicating node");
        self.hold.next_free(fence).map(|(event, _)| match event {
            CallEvent::InternalEvent { call_ref, outcome, .. } => {
                (call_ref, outcome.parse().expect("a number"))
            }
            other => panic!("another event: {other:?}"),
        })
    }
}

fn raised(call_ref: &str, nth: usize) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call_ref.to_string(),
        topic: "raised".into(),
        outcome: nth.to_string(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

/// A call that moves: its events wait behind those the hold still has, then go
/// to the call's queue themselves.
#[tokio::test(start_paused = true)]
async fn the_events_of_a_call_that_moves_keep_their_order() {
    let mut s = Scene::new().await;
    let call = s.call("w1", "moves");
    (0..CALL_HELD_MAX).for_each(|nth| assert!(s.takes(&call, nth)));
    assert_eq!(s.gives(), None, "the backup catches up");
    assert!(s.takes(&call, CALL_HELD_MAX), "behind the others");
    let mut given: Vec<_> = (0..5).filter_map(|_| s.gives()).collect();
    assert!(s.takes(&call, CALL_HELD_MAX + 1), "behind those left");
    given.extend(std::iter::from_fn(|| s.gives()));
    let expected: Vec<_> = (0..CALL_HELD_MAX + 2).map(|nth| (call.call_ref.clone(), nth)).collect();
    assert_eq!(given, expected);
    assert!(!s.takes(&call, CALL_HELD_MAX + 2), "none is held: to its queue");
}

/// Two calls of one backup, one with many events, and one of another backup.
#[tokio::test(start_paused = true)]
async fn the_calls_a_backup_frees_give_in_turn_and_in_order() {
    let mut s = Scene::new().await;
    let [many, one] = ["many", "one"].map(|cid| s.call("w1", cid));
    let still_held = s.call("w2", "still-held");
    assert!(s.takes(&still_held, 0));
    (0..4).for_each(|nth| assert!(s.takes(&many, nth)));
    assert!(s.takes(&one, 0));
    s.answers("w1");
    let first = [s.gives(), s.gives()].map(|given| given.expect("one is free").0);
    assert_eq!(first, [many.call_ref.clone(), one.call_ref.clone()], "in turn");
    assert!(s.takes(&many, 4), "behind those left");
    assert!(!s.takes(&one, 1), "none is held: to its queue");
    let given: Vec<_> = std::iter::from_fn(|| s.gives()).collect();
    assert_eq!(given, [1, 2, 3, 4].map(|nth| (many.call_ref.clone(), nth)));
}

/// The fence closes again while freed events are left.
#[tokio::test(start_paused = true)]
async fn a_freed_event_left_behind_a_new_gap_is_held_again() {
    let mut s = Scene::new().await;
    let call = s.call("w1", "again");
    (0..2).for_each(|nth| assert!(s.takes(&call, nth)));
    s.answers("w1");
    assert_eq!(s.gives(), Some((call.call_ref.clone(), 0)));
    s.fence().stream_opening("w1");
    assert_eq!(s.gives(), None, "held again");
    s.answers("w1");
    assert_eq!(s.gives(), Some((call.call_ref.clone(), 1)));
}

/// The next message `peer` receives, whole.
async fn next(peer: &dyn UdpEndpoint) -> String {
    let heard = tokio::time::timeout(Duration::from_millis(500), peer.recv()).await;
    let packet = heard.expect("in time").expect("the endpoint is open");
    String::from_utf8_lossy(&packet.raw).to_string()
}

/// RFC 3261 §14.2: the re-INVITE of a call whose share is full while another
/// moves draws 500 with a Retry-After. The node's own work is held, and a BYE
/// ends the call once its backup answered.
#[tokio::test(start_paused = true)]
async fn a_full_call_that_may_not_move_refuses_what_its_queue_would() {
    let s = Scene::new().await;
    let [moves, full] = ["moves", "full"].map(|cid| s.call("w1", cid));
    let caller = s.net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("binds");
    let ctx = s.n.core.router_ctx();
    for call in [&moves, &full] {
        for nth in 0..=CALL_HELD_MAX {
            ctx.reentry_tx.send(raised(&call.call_ref, nth)).expect("the router runs");
        }
    }
    sip_clock::testkit::settle().await;
    let bye = String::from_utf8(caller_bye(&full)).expect("text");
    let reinvite = bye
        .replace("BYE", "INVITE")
        .replace("z9hG4bK-bye", "z9hG4bK-reinvite")
        .replace("Content-Length", "Contact: <sip:alice@10.0.0.9:5060>\r\nContent-Length");
    caller.send_to(reinvite.as_bytes(), NODE_SIP_ADDR.into()).await.expect("sent");
    let refused = next(caller.as_ref()).await;
    assert!(refused.starts_with("SIP/2.0 500"), "{refused}");
    assert!(refused.contains("Retry-After: "), "{refused}");
    let ack = reinvite.replace("INVITE", "ACK");
    caller.send_to(ack.as_bytes(), NODE_SIP_ADDR.into()).await.expect("sent");
    ctx.reentry_tx.send(raised(&full.call_ref, 0)).expect("the router runs");
    let bye = bye.replace("CSeq: 2", "CSeq: 3");
    s.answers("w1");
    caller.send_to(bye.as_bytes(), NODE_SIP_ADDR.into()).await.expect("sent");
    let ended = next(caller.as_ref()).await;
    assert!(ended.starts_with("SIP/2.0 200") && ended.contains("CSeq: 3 BYE"), "{ended}");
    assert_eq!(s.n.metrics.queue_drops_total(), 1, "the re-INVITE alone");
}
