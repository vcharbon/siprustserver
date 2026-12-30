//! Client INVITE seeds and the bounds of a hop that says nothing (RFC 3261
//! §17.1.1.2): a hop already reported dead, inside its first copy's Timer B and
//! past it, and a hop nothing is known of. And the INVITE bound its first copy
//! started, run on by the seed, which leaves a callee who answered the time to
//! repeat his 2xx, past that bound too.

use std::sync::Arc;

use crate::common;
use call::TxnTimeoutKind;
use common::*;
use sip_message::{CustomParser, SipMessage, SipRequest, Transport};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{
    Home, HomeId, HomedSeed, TransactionConfig, TransactionEvent, TransactionLayer, TxnSeed,
};

const CALL_REF: &str = "w0|seed-bound@10.0.0.9|atag";
const CALL_ID: &str = "seed-bound";
const BRANCH: &str = "z9hG4bK-seed-bound";

/// Timer B and the hold that follows a give-up, 64·T1 each.
const HOLD_MS: u64 = 32_000;

/// The first-response deadline of [`first_response_stack`].
const FIRST_RESPONSE_MS: u64 = 5_000;

/// The bound of an INVITE in Proceeding, past Timer B.
const RINGING_MS: u64 = 60_000;

async fn first_response_stack() -> Stack {
    let config = TransactionConfig {
        udp_queue_max: 64,
        invite_initial_timeout_ms: RINGING_MS,
        invite_first_response_timeout_ms: FIRST_RESPONSE_MS,
        ..common::config()
    };
    Stack::build_with_config(5, 64, config).await
}

/// The seed of an INVITE the record holds no word of the hop for.
fn unheard() -> TxnSeed {
    TxnSeed::ClientInvite {
        invite: invite(),
        dest: addr(PEER),
        provisional: false,
        cancel: None,
        ack_ahead: None,
        bound_ms: None,
        invite_left_ms: None,
    }
}

fn invite() -> SipRequest {
    invite_with_cr_lg(CALL_REF, CALL_ID, BRANCH, "b-1")
}

fn cancel() -> Option<Box<SipRequest>> {
    let handle =
        sip_message::generators::InviteClientTransactionHandle { original_invite: invite() };
    let cancel = sip_message::generators::generate_cancel(&handle, &[]);
    Some(Box::new(cancel.expect("the CANCEL builds")))
}

fn requests(sent: &[SipMessage]) -> Vec<String> {
    sent.iter()
        .filter_map(|m| match m {
            SipMessage::Request(r) => Some(r.method().as_str().to_string()),
            SipMessage::Response(_) => None,
        })
        .collect()
}

fn timed_out(events: &[TransactionEvent]) -> bool {
    events.iter().any(|e| matches!(e, TransactionEvent::Timeout { .. }))
}

/// It gives up at what is left of Timer B, its end unreported, and is held
/// 64·T1 from there.
#[tokio::test(start_paused = true)]
async fn a_seed_inside_timer_b_ends_there_unreported() {
    let mut stack = Stack::build(5, 64, 64).await;
    let seed = TxnSeed::ClientInvite {
        invite: invite(),
        dest: addr(PEER),
        provisional: false,
        cancel: cancel(),
        ack_ahead: None,
        bound_ms: Some(20_000),
        invite_left_ms: None,
    };
    stack.txn.seed(CALL_REF, vec![seed]).await.unwrap();
    elapse_ms(20_000 + HOLD_MS - 100).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"], "sent once more, at the seed");
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "held past its give-up");
    elapse_ms(200).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    assert!(!timed_out(&stack.drain_events()), "its hop was reported dead already");
}

/// Nothing is sent for it until the hop rings, which releases its CANCEL.
#[tokio::test(start_paused = true)]
async fn a_seed_past_timer_b_sends_only_the_cancel_a_late_provisional_releases() {
    let stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
        takes_2xx: false,
    };
    assert_eq!(stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap(), 1);
    elapse_ms(8_000).await;
    assert_eq!(requests(&stack.drain_peer()), [""; 0], "nothing leaves at the seed");

    stack.inject(&response_bytes(180, "Ringing", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["CANCEL"]);
    stack.inject(&response_bytes(200, "OK", "CANCEL", BRANCH, CALL_ID, true)).await;
    stack.inject(&response_bytes(487, "Request Terminated", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["ACK"]);
}

/// A late 200 goes up once, for the TU to ACK and BYE (RFC 3261 §13.2.2.4),
/// and drops the CANCEL.
#[tokio::test(start_paused = true)]
async fn a_late_200_to_a_seed_past_timer_b_goes_up_and_drops_its_cancel() {
    let mut stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
        takes_2xx: false,
    };
    stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap();
    stack.inject(&response_bytes(200, "OK", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    let taken = stack.drain_events().iter().filter(|e| takes_a_200(e)).count();
    assert_eq!(taken, 1);
    assert_eq!(requests(&stack.drain_peer()), [""; 0], "no CANCEL past the final");
}

fn takes_a_200(event: &TransactionEvent) -> bool {
    match event {
        TransactionEvent::Message { message, matched_client_txn: true, .. } => {
            matches!(message.as_ref(), SipMessage::Response(r) if r.status() == 200)
        }
        _ => false,
    }
}

/// A hop that stays silent leaves nothing past the hold.
#[tokio::test(start_paused = true)]
async fn a_seed_past_timer_b_is_gone_at_the_end_of_its_hold() {
    let mut stack = Stack::build(5, 64, 64).await;
    let given_up = TxnSeed::ClientGivenUp {
        invite: invite(),
        dest: addr(PEER),
        cancel: cancel(),
        bound_ms: 9_000,
        takes_2xx: false,
    };
    stack.txn.seed(CALL_REF, vec![given_up]).await.unwrap();
    elapse_ms(9_100).await;
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    assert!(!timed_out(&stack.drain_events()));
}

/// The record names no end of the INVITE bound: every deadline runs from the
/// seed. Silent to the copies Timer A paces from there, the hop is reported dead
/// once, at the first-response deadline, and Timer B ends the transaction
/// (ADR-0044).
#[tokio::test(start_paused = true)]
async fn a_seed_of_a_hop_that_stays_silent_reports_it_dead_at_the_first_response_deadline() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![unheard()]).await.unwrap();
    elapse_ms(FIRST_RESPONSE_MS - 100).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"; 3], "at 0, 1 s and 3 s");
    assert!(!timed_out(&stack.drain_events()), "not before the deadline");
    elapse_ms(200).await;
    let dead = stack.drain_events();
    let reported = |e: &TransactionEvent| {
        matches!(e, TransactionEvent::Timeout { kind: TxnTimeoutKind::Response, .. })
    };
    assert_eq!(dead.iter().filter(|e| reported(e)).count(), 1);
    elapse_ms(2 * HOLD_MS).await;
    assert!(!timed_out(&stack.drain_events()), "reported once");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// The copy draws a 100: the hop is alive, the copies stop, and the INVITE bound
/// replaces Timer B.
#[tokio::test(start_paused = true)]
async fn a_seed_whose_copy_draws_a_100_is_not_reported_dead() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![unheard()]).await.unwrap();
    elapse_ms(20).await;
    stack.inject(&response_bytes(100, "Trying", "INVITE", BRANCH, CALL_ID, false)).await;
    elapse_ms(HOLD_MS + 1_000).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"], "Timer A stops on the 100");
    assert!(!timed_out(&stack.drain_events()), "past the deadline and past Timer B");
    assert_eq!(stack.txn.metrics().active_transactions(), 1);
}

/// The seed of an INVITE with `left` of its INVITE bound to run, `provisional`
/// saying whether its hop is on record as having answered.
fn with_left(left: u64, provisional: bool, cancel: Option<Box<SipRequest>>) -> TxnSeed {
    TxnSeed::ClientInvite {
        invite: invite(),
        dest: addr(PEER),
        provisional,
        cancel,
        ack_ahead: None,
        bound_ms: None,
        invite_left_ms: Some(left),
    }
}

/// The kinds of the timeouts reported so far.
fn timeouts(stack: &mut Stack) -> Vec<TxnTimeoutKind> {
    let kind = |e: &TransactionEvent| match e {
        TransactionEvent::Timeout { kind, .. } => Some(*kind),
        _ => None,
    };
    stack.drain_events().iter().filter_map(kind).collect()
}

#[tokio::test(start_paused = true)]
async fn a_seed_whose_hop_answered_gives_up_at_what_is_left_of_its_invite_bound() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(20_000, true, None)]).await.unwrap();
    elapse_ms(19_900).await;
    assert_eq!(timeouts(&mut stack), []);
    elapse_ms(200).await;
    assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Transaction]);
    assert_eq!(requests(&stack.drain_peer()), [""; 0], "a hop that answered is sent no copy");
}

#[tokio::test(start_paused = true)]
async fn a_100_to_the_copy_leaves_the_seed_what_is_left_of_its_invite_bound() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(45_000, false, None)]).await.unwrap();
    elapse_ms(1_500).await;
    stack.inject(&response_bytes(100, "Trying", "INVITE", BRANCH, CALL_ID, false)).await;
    elapse_ms(43_400).await;
    assert_eq!(timeouts(&mut stack), []);
    elapse_ms(200).await;
    assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Transaction]);
}

/// The deadline runs from the first copy, sent 2 s before the seed.
#[tokio::test(start_paused = true)]
async fn a_silent_hop_is_reported_dead_at_what_is_left_of_its_first_response_deadline() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(RINGING_MS - 2_000, false, None)]).await.unwrap();
    elapse_ms(FIRST_RESPONSE_MS - 2_100).await;
    assert_eq!(timeouts(&mut stack), []);
    elapse_ms(200).await;
    assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Response]);
    elapse_ms(2 * HOLD_MS).await;
    assert_eq!(timeouts(&mut stack), [], "reported once");
}

/// A hop that answered 2xx absorbs the seed's copy (RFC 6026 §7.1): it is
/// reported dead once its own next copy of that 2xx, T2 apart at most and no
/// further apart than its INVITE is old, is overdue (RFC 3261 §13.3.1.4), its
/// INVITE bound about to end or ended included.
#[tokio::test(start_paused = true)]
async fn a_hop_has_the_time_to_repeat_its_2xx_after_a_late_seed() {
    for (invite_age, reported_at) in
        [(3_000, 3_500), (20_000, 4_500), (RINGING_MS - 1_000, 4_500), (RINGING_MS, 4_500)]
    {
        let mut stack = first_response_stack().await;
        let seed = with_left(RINGING_MS - invite_age, false, None);
        stack.txn.seed(CALL_REF, vec![seed]).await.unwrap();
        elapse_ms(reported_at - 100).await;
        assert_eq!(timeouts(&mut stack), [], "{invite_age} ms past the INVITE");
        elapse_ms(200).await;
        assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Response], "{invite_age} ms");
    }
}

/// So has a hop whose provisional is on record, which is sent no copy.
#[tokio::test(start_paused = true)]
async fn a_hop_that_rang_has_the_time_to_repeat_its_2xx_after_a_late_seed() {
    for left in [1_000, 0] {
        let mut stack = first_response_stack().await;
        stack.txn.seed(CALL_REF, vec![with_left(left, true, None)]).await.unwrap();
        elapse_ms(4_400).await;
        assert_eq!(timeouts(&mut stack), [], "{left} ms left");
        elapse_ms(200).await;
        assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Transaction], "{left} ms left");
        assert_eq!(requests(&stack.drain_peer()), [""; 0]);
    }
}

/// And one whose answer to the copy is a 100: that 100 may cross its 2xx.
#[tokio::test(start_paused = true)]
async fn a_100_to_the_copy_of_a_seed_past_its_bound_cuts_nothing_of_what_it_was_left() {
    let mut stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(0, false, None)]).await.unwrap();
    elapse_ms(20).await;
    stack.inject(&response_bytes(100, "Trying", "INVITE", BRANCH, CALL_ID, false)).await;
    elapse_ms(4_380).await;
    assert_eq!(timeouts(&mut stack), []);
    elapse_ms(200).await;
    assert_eq!(timeouts(&mut stack), [TxnTimeoutKind::Transaction]);
}

/// The CANCEL of a hop that answered leaves at the seed, with no INVITE, and its
/// 487 is ACKed (RFC 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn a_seed_past_its_invite_bound_sends_its_cancel_alone() {
    let stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(0, true, cancel())]).await.unwrap();
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["CANCEL"]);
    cancelled_hop_ends(stack).await;
}

/// With no provisional on record, the INVITE leaves again, and the CANCEL waits
/// for the provisional that copy draws (RFC 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn a_seed_past_its_invite_bound_holds_its_cancel_for_a_provisional() {
    let stack = first_response_stack().await;
    stack.txn.seed(CALL_REF, vec![with_left(0, false, cancel())]).await.unwrap();
    elapse_ms(400).await;
    assert_eq!(requests(&stack.drain_peer()), ["INVITE"], "no CANCEL yet");
    stack.inject(&response_bytes(180, "Ringing", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["CANCEL"]);
    cancelled_hop_ends(stack).await;
}

/// The hop answers the CANCEL on the wire: its 487 is ACKed, no timeout is
/// reported, and nothing is left.
async fn cancelled_hop_ends(mut stack: Stack) {
    stack.inject(&response_bytes(200, "OK", "CANCEL", BRANCH, CALL_ID, true)).await;
    stack.inject(&response_bytes(487, "Request Terminated", "INVITE", BRANCH, CALL_ID, true)).await;
    elapse_ms(20).await;
    assert_eq!(requests(&stack.drain_peer()), ["ACK"]);
    elapse_ms(2 * HOLD_MS).await;
    assert_eq!(timeouts(&mut stack), [], "its 487 ended it");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
}

/// An INVITE rebuilt for a silent hop is repeated as its own home repeats, whatever the
/// first home does: by datagrams on the schedule of Timer A, whose first rung is the copy
/// at the seed, and never on a connection.
#[tokio::test(start_paused = true)]
async fn an_unheard_seed_is_repeated_as_its_home_repeats() {
    for (first, second, copies) in
        [(Transport::Udp, Transport::Tcp, 1), (Transport::Tcp, Transport::Udp, 3)]
    {
        let net = SimulatedSignalingNetwork::new(1);
        let bound = async |over: Transport, at: &str| {
            let bind = BindUdpOpts::new(addr(at), 64);
            let endpoint = match over {
                Transport::Udp => net.bind_udp(bind).await,
                _ => net.bind_stream(BindStreamOpts::new(bind)).await,
            };
            endpoint.expect("binds")
        };
        let hop = bound(second, PEER).await;
        let mut homes = Vec::new();
        for over in [first, second] {
            let endpoint = bound(over, B2BUA).await;
            homes.push(Home { endpoint, advertised: None, peers_over: None, realm: None });
        }
        let parser = Arc::new(CustomParser::new());
        let (txn, _events) =
            TransactionLayer::spawn_homed(homes, parser, config()).expect("the homes are served");
        let seed = HomedSeed { home: HomeId::new(1), ..unheard().into() };
        assert_eq!(txn.seed(CALL_REF, vec![seed]).await.expect("open"), 1);
        elapse_ms(4_000).await;
        let mut sent = 0;
        while let Some(packet) = hop.try_recv() {
            assert!(packet.raw.starts_with(b"INVITE "));
            sent += 1;
        }
        assert_eq!(sent, copies, "{second} behind {first}");
    }
}
