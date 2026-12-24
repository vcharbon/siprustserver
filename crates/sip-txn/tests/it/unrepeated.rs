//! What the layer drops over UDP, whose sender repeats it, is refused on a
//! connection, where no copy comes. A muted Call-ID stays silent there too.

use crate::common;
use common::*;

use call::TxnKind;
use sip_message::SipMessage;
use sip_txn::parse_refusal::PARSE_REFUSAL_BURST;
use sip_txn::timers::T1;
use sip_txn::{CallIdBudget, ServerTxnKey, TransactionConfig, TransactionEvent};

/// The finals the peer received, each its status and the method it answers.
fn finals(stack: &Stack) -> Vec<(u16, String)> {
    let answers = stack.drain_peer().into_iter().filter_map(|m| match m {
        SipMessage::Response(r) if r.status() >= 200 => Some(r),
        _ => None,
    });
    answers.map(|r| (r.status(), r.cseq().method().as_str().to_string())).collect()
}

fn one(status: u16, method: &str) -> Vec<(u16, String)> {
    vec![(status, method.to_string())]
}

async fn sent(stack: &Stack, raw: &[u8]) {
    stack.inject(raw).await;
    elapse_ms(20).await;
}

fn stray(method: &str, n: usize) -> Vec<u8> {
    inbound_request(method, &format!("z9hG4bK-s{n}"), &format!("s{n}@u"), Some("peer-tag"))
}

#[tokio::test(start_paused = true)]
async fn a_request_that_finds_the_unattributed_lane_full_draws_a_503() {
    let config = TransactionConfig { unattributed_lane: Some(1), ..config() };
    let stack = Stack::over_connections(PEER, config).await;
    sent(&stack, &stray("BYE", 0)).await;
    assert!(finals(&stack).is_empty(), "the one the lane holds is its consumer's");
    sent(&stack, &stray("INVITE", 2)).await;
    assert_eq!(finals(&stack), one(503, "INVITE"));
    sent(&stack, &stray("ACK", 3)).await;
    assert!(finals(&stack).is_empty());
    assert_eq!(stack.txn.metrics().active_transactions(), 1);
}

/// What names no call waits behind the work of calls and stops no call of its
/// connection from being read; one connection takes a quarter of the lane at most.
#[tokio::test(start_paused = true)]
async fn strays_that_wait_leave_their_connection_to_its_calls() {
    const SHARE: usize = 64;
    for method in ["BYE", "OPTIONS"] {
        let config = TransactionConfig {
            unattributed_lane: Some(4 * SHARE),
            stateless_options: true,
            keepalive_key: Some(probe_key()),
            ..config()
        };
        let mut stack = Stack::over_connections(PEER, config).await;
        let mut lane = stack.events.take_unattributed_lane().expect("the layer runs a lane");
        let to_tag = (method == "BYE").then_some("peer-tag");
        let stray = |n: usize| {
            let (branch, call) = (format!("z9hG4bK-s{n}"), format!("s{n}@u"));
            inbound_request(method, &branch, &call, to_tag)
        };
        for n in 0..SHARE {
            sent(&stack, &stray(n)).await;
        }
        assert!(finals(&stack).is_empty(), "past the places of its connection's queue");
        for n in 0..SHARE {
            sent(&stack, &stray(SHARE + n)).await;
            assert_eq!(finals(&stack), one(503, method));
        }
        assert_eq!(stack.txn.metrics().active_transactions(), SHARE, "none for the refused");
        let live = inbound_request("INVITE", "z9hG4bK-live", "live@u", None);
        sent(&stack, &live).await;
        let taken = stack.drain_events();
        assert!(matches!(&taken[..], [TransactionEvent::Message { .. }]), "{taken:?}");

        assert!(lane.try_recv().is_ok());
        sent(&stack, &stray(5_000)).await;
        assert!(finals(&stack).is_empty(), "one was taken: there is room for one");
        sent(&stack, &stray(5_001)).await;
        assert_eq!(finals(&stack), one(503, method));
    }
}

/// The INVITE may belong to a call its consumer knows by its dialog: the event
/// of its CANCEL waits for the lane's room, behind it.
#[tokio::test(start_paused = true)]
async fn a_cancel_that_finds_the_unattributed_lane_full_is_answered_and_told() {
    let config = TransactionConfig { unattributed_lane: Some(1), ..config() };
    let mut stack = Stack::over_connections(PEER, config).await;
    let mut lane = stack.events.take_unattributed_lane().expect("the layer runs a lane");
    sent(&stack, &stray("INVITE", 0)).await;
    assert!(finals(&stack).is_empty());
    sent(&stack, &stray("CANCEL", 0)).await;
    let answered = finals(&stack);
    assert_eq!(answered, [(200, "CANCEL".to_string()), (487, "INVITE".to_string())]);

    assert!(matches!(lane.try_recv(), Ok(TransactionEvent::Message { .. })));
    assert!(lane.try_recv().is_err(), "the lane held the INVITE alone");
    elapse_ms(200).await;
    assert!(matches!(lane.try_recv(), Ok(TransactionEvent::Cancelled { .. })));
    assert!(stack.drain_events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_probe_that_finds_its_lane_full_draws_a_503() {
    let config = TransactionConfig {
        stateless_options: true,
        keepalive_lane: Some(1),
        keepalive_key: Some(probe_key()),
        ..config()
    };
    let stack = Stack::over_connections(PEER, config).await;
    sent(&stack, &signed_probe("z9hG4bK-p1", "p1@u")).await;
    assert!(finals(&stack).is_empty());
    sent(&stack, &signed_probe("z9hG4bK-p2", "p2@u")).await;
    assert_eq!(finals(&stack), one(503, "OPTIONS"));
}

#[tokio::test(start_paused = true)]
async fn a_request_its_consumer_forgets_is_refused() {
    let mut stack = Stack::over_connections(PEER, config()).await;
    let info = stray("INFO", 0);
    sent(&stack, &info).await;
    let key = ServerTxnKey::of(&request_of(&info)).expect("a branch");
    stack.txn.forget_unanswered(&key, "s0@u", "caller-tag");
    elapse_ms(20).await;
    assert_eq!(finals(&stack), one(500, "INFO"));
    assert_eq!(stack.txn.metrics().active_transactions(), 0);

    let bye = stray("BYE", 1);
    sent(&stack, &bye).await;
    let key = ServerTxnKey::of(&request_of(&bye)).expect("a branch");
    stack.txn.attach_server_to_call(key, "over").await.expect("runs");
    assert_eq!(stack.txn.forget_unanswered_of_call("over").await.expect("runs"), 1);
    assert_eq!(stack.txn.active_txn_count_for_call("over", &[]).await.expect("runs"), 0);
    elapse_ms(T1 - 1).await;
    assert!(finals(&stack).is_empty(), "what was queued behind the release may answer");
    elapse_ms(20).await;
    assert_eq!(finals(&stack), one(481, "BYE"));
    let _ = stack.drain_events();
}

/// Whether its answer comes before the refusal or after it, one final leaves.
#[tokio::test(start_paused = true)]
async fn a_request_answered_behind_its_calls_release_draws_that_answer_alone() {
    for (answered_after, status) in [(100, 200), (T1 + 100, 481)] {
        let mut stack = Stack::over_connections(PEER, config()).await;
        let bye = stray("BYE", 0);
        sent(&stack, &bye).await;
        let key = ServerTxnKey::of(&request_of(&bye)).expect("a branch");
        stack.txn.attach_server_to_call(key, "over").await.expect("runs");
        stack.txn.forget_unanswered_of_call("over").await.expect("runs");
        elapse_ms(answered_after).await;
        let ok = parse_response(&response_bytes(200, "OK", "BYE", "z9hG4bK-s0", "s0@u", true));
        stack.txn.send_response(ok, addr(PEER)).await.expect("sent");
        elapse_ms(T1 + 100).await;
        assert_eq!(finals(&stack), one(status, "BYE"));
        let _ = stack.drain_events();
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_already_answered_is_not_refused_when_forgotten() {
    let mut stack = Stack::over_connections(PEER, config()).await;
    let info = stray("INFO", 0);
    sent(&stack, &info).await;
    let ok = parse_response(&response_bytes(200, "OK", "INFO", "z9hG4bK-s0", "s0@u", true));
    stack.txn.send_response(ok, addr(PEER)).await.expect("sent");
    let key = ServerTxnKey::of(&request_of(&info)).expect("a branch");
    stack.txn.forget_unanswered(&key, "s0@u", "caller-tag");
    elapse_ms(20).await;
    assert_eq!(finals(&stack), one(200, "INFO"));
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn nothing_leaves_under_a_muted_call_id() {
    let budget = CallIdBudget { messages: 2, entries: CallIdBudget::ENTRIES };
    let config = TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut stack = Stack::over_connections(PEER, config).await;
    let under = |method: &str, n: usize, tag| {
        inbound_request(method, &format!("z9hG4bK-m{n}"), "muted@u", tag)
    };
    for n in 0..2 {
        sent(&stack, &under("INFO", n, Some("t"))).await;
    }
    assert!(finals(&stack).is_empty(), "inside the budget they are the consumer's");
    sent(&stack, &under("BYE", 2, Some("t"))).await;
    sent(&stack, &under("INVITE", 3, None)).await;
    let own = outbound_request("INFO", "z9hG4bK-own");
    let own = String::from_utf8(own.image().to_vec()).expect("text");
    let own = own.replace("handle-shape-test", "muted@u");
    let own = request_of(own.as_bytes());
    stack.txn.send_request(own, addr(PEER), TxnKind::NonInvite).await.expect("taken");
    elapse_ms(20).await;
    assert!(stack.drain_peer().is_empty());
    let _ = stack.drain_events();
}

#[tokio::test(start_paused = true)]
async fn every_request_that_does_not_parse_draws_its_400() {
    let stack = Stack::over_connections(PEER, config()).await;
    let count = usize::try_from(PARSE_REFUSAL_BURST).expect("a count") + 50;
    let mut refused = Vec::new();
    for n in 0..count {
        let raw = String::from_utf8(stray("INFO", n)).expect("text");
        let unread = raw.replace("Max-Forwards: 70", "Max-Forwards: abc");
        stack.inject(unread.as_bytes()).await;
        if n % 25 == 24 {
            elapse_ms(5).await;
            refused.extend(finals(&stack));
        }
    }
    assert_eq!(refused.len(), count);
    assert!(refused.iter().all(|(status, method)| (*status, method.as_str()) == (400, "INFO")));
}
