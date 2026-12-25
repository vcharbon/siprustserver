//! The possibly-confirmed hold (ADR-0055 §4) through whole turns: on a call a
//! takeover copy serves, the callee's BYE on a dialog the record holds early
//! proves it answered, so the caller, whom the record holds unanswered, may
//! hold the 2xx the dead owner relayed. She is sent her non-2xx under the tag
//! that 2xx carried and that dialog is BYEd on her ACK or at 64·T1; on a call
//! one node served the caller is answered and nothing is held.

use b2bua_sdk::event::CallEvent;
use call::helpers::Resolved;
use call::{Call, Dialog, DialogId, DialogState, Direction, OutboundInvite, TimerKey, TimerType};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use super::test_support::{invite, node, src, turn};
use crate::config::B2buaConfig;
use crate::effects::{HandlerResult, OutboundBody};
use crate::initial_invite::build_initial_call;
use crate::rule_chain::{rule_chain_turn, TurnInput};

/// A call `w0` serves with `w1` as its backup, ringing at `b-1` on the
/// callee's early dialog `b2bua-b-tag`/`bob-tag`, the caller unanswered.
fn ringing() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut call = build_initial_call(
        &invite("w0", "w1", "possibly-confirmed"),
        src(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    b.call_id = "b-cid@10.0.0.2".into();
    b.invite = Some(call::RequestRecord::dialled(1, None, OutboundInvite::new("b2bua-b-tag", 0)));
    b.own_tag = None;
    *b.invite_final_sent_mut() = None;
    let mut bob = Dialog::new("b2bua-b-tag", "bob-tag", DialogState::Early, 1);
    bob.remote_target = "sip:bob@10.0.0.2:5060".into();
    b.dialogs = vec![bob].into();
    call::helpers::add_b_leg(&mut call, b);
    call
}

fn parse(raw: &str) -> SipMessage {
    CustomParser::new().parse(raw.as_bytes()).expect("a message")
}

/// The callee's BYE on his early dialog.
fn bye_from_bob() -> CallEvent {
    let raw = "BYE sip:b2bua@127.0.0.2:5080;leg=b-1 SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKbobbye\r\n\
Max-Forwards: 70\r\n\
From: <sip:bob@10.0.0.2>;tag=bob-tag\r\n\
To: <sip:svc@127.0.0.2>;tag=b2bua-b-tag\r\n\
Call-ID: b-cid@10.0.0.2\r\n\
CSeq: 1 BYE\r\n\
Content-Length: 0\r\n\r\n";
    CallEvent::sip(parse(raw), "10.0.0.2:5060".parse().unwrap())
}

/// One turn of `event` on `leg` under `node`'s framework.
fn turn_on(
    node: &super::test_support::Node,
    call: Call,
    event: &CallEvent,
    leg: &str,
    resolved: Resolved,
    now_ms: i64,
) -> HandlerResult {
    let call_ref = call.call_ref.clone();
    let placed = crate::router::topology_cookie::placement(&call);
    let owners =
        node.core.router_ctx().owners_of(&crate::store::Enveloped::new(call.clone(), placed));
    let input = TurnInput {
        event,
        call_ref: &call_ref,
        source_leg_id: leg,
        direction: if leg == "a" { Direction::FromA } else { Direction::FromB },
        resolved,
        matched_client_txn: false,
        now_ms,
        owners,
    };
    let fw = node.core.router_ctx().framework();
    rule_chain_turn(&fw, call, input, &mut turn(1)).expect("the turn crosses no cap")
}

/// The callee's BYE on a call `ordinal` serves.
fn bob_hangs_up_at(node: &super::test_support::Node) -> HandlerResult {
    let on_bob = DialogId { our_tag: "b2bua-b-tag".into(), peer_tag: "bob-tag".into() };
    let resolved = Resolved { dialog: Some(on_bob), record: None, ..Default::default() };
    turn_on(node, ringing(), &bye_from_bob(), "b-1", resolved, 1_000)
}

/// What `result` sends the caller: `(status or method, To- or From-tag ours)`.
fn toward_alice(result: &HandlerResult) -> Vec<(String, String)> {
    result
        .effects
        .outbound
        .iter()
        .filter(|e| e.leg_id.as_deref() == Some("a"))
        .filter_map(|e| match &e.body {
            OutboundBody::Response(r) => {
                Some((r.status().to_string(), r.to().tag().unwrap_or_default().to_string()))
            }
            OutboundBody::Request(r) => Some((
                r.method().as_str().to_string(),
                r.from().tag().unwrap_or_default().to_string(),
            )),
            OutboundBody::Datagram(_) => None,
        })
        .collect()
}

/// The caller dialog `result`'s call holds possibly confirmed.
fn held(result: &HandlerResult) -> Option<(String, i64)> {
    result.call.timers.iter().find_map(|t| match t.timer_type() {
        TimerType::PossiblyConfirmed { tag } => Some((tag.clone(), t.fire_at)),
        _ => None,
    })
}

#[tokio::test(start_paused = true)]
async fn a_copy_holds_the_caller_dialog_the_callee_answered_and_byes_it_at_its_deadline() {
    let copy = node("w1").await;
    let first = bob_hangs_up_at(&copy);
    let (tag, until) = held(&first).expect("the caller dialog is held");
    assert_eq!(
        toward_alice(&first),
        [("503".to_string(), tag.clone())],
        "her non-2xx under the tag the dead owner's 2xx carried, no BYE before her ACK or 64·T1"
    );
    assert_eq!(until, 1_000 + 32_000, "held for 64·T1");
    assert_eq!(first.call.state, call::CallModelState::Terminating, "the call waits for it");

    let fire = CallEvent::Timer {
        key: TimerKey::call(TimerType::PossiblyConfirmed { tag: tag.clone() }),
        generation: 0,
        call_ref: first.call.call_ref.clone(),
        incarnation: None,
    };
    let last = turn_on(&copy, first.call, &fire, "a", Resolved::default(), until);
    assert_eq!(toward_alice(&last), [("BYE".to_string(), tag)], "the held dialog is BYEd");
    assert_eq!(held(&last), None);
}

#[tokio::test(start_paused = true)]
async fn her_ack_naming_the_held_dialog_draws_its_bye_at_once() {
    let copy = node("w1").await;
    let first = bob_hangs_up_at(&copy);
    let (tag, _) = held(&first).expect("the caller dialog is held");
    let inv = crate::test_call::caller_of(&first.call);
    let ack = inv
        .thaw()
        .with_method(sip_message::Method::Ack)
        .set(inv.to().clone().with_tag(tag.as_str()))
        .set(sip_message::header::CSeq::new(inv.cseq().seq(), sip_message::Method::Ack))
        .freeze()
        .expect("the ACK is complete");
    let event = CallEvent::sip(SipMessage::Request(ack), src());
    let acked = turn_on(&copy, first.call, &event, "a", Resolved::default(), 2_000);
    assert_eq!(toward_alice(&acked), [("BYE".to_string(), tag)], "her ACK proves the 2xx");
    assert_eq!(held(&acked), None);
}

#[tokio::test(start_paused = true)]
async fn on_a_call_one_node_served_the_caller_is_answered_and_nothing_held() {
    let primary = node("w0").await;
    let result = bob_hangs_up_at(&primary);
    assert_eq!(held(&result), None, "no other owner could have answered her");
    let sent = toward_alice(&result);
    assert_eq!(sent.len(), 1, "her one final: {sent:?}");
    assert!(sent[0].0.starts_with('5') || sent[0].0.starts_with('4'), "a non-2xx: {sent:?}");
}

/// The requests `peer` receives within `within`.
async fn requests_heard(
    peer: &dyn sip_net::UdpEndpoint,
    within: std::time::Duration,
) -> Vec<sip_message::SipRequest> {
    let mut requests = Vec::new();
    let deadline = tokio::time::Instant::now() + within;
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, peer.recv()).await {
        if let SipMessage::Request(r) = parse(&String::from_utf8_lossy(&p.raw)) {
            requests.push(r);
        }
    }
    requests
}

/// A held caller whose call's primary departs: the backup's copy is the
/// only node left to end the call, so it serves the hold to its end — it is
/// not discharged, and not shed once its transactions clear — and the held
/// dialog is BYEd at 64·T1, and the copy ends the call with its one CDR
/// (ADR-0055 §4, §5).
#[tokio::test(start_paused = true)]
async fn a_held_caller_of_a_departed_primary_is_byed_by_the_backup() {
    use std::time::Duration;

    use sip_message::generators::{generate_response, GenerateResponseOpts};
    use sip_net::{BindUdpOpts, SignalingNetwork};

    use crate::store::{CallStore, PartitionRole, PutOpts};

    let first = bob_hangs_up_at(&node("w1").await);
    let (tag, _) = held(&first).expect("the caller dialog is held");
    let call_ref = first.call.call_ref.clone();
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let backup = super::test_support::node_on(&net, "w1", |_| {}, Vec::new()).await;
    // Her dialog's route set starts at the proxy her INVITE came through.
    let proxy = net.bind_udp(BindUdpOpts::new("10.0.0.1:5060".parse().unwrap(), 64)).await.unwrap();
    let _caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let body = crate::store::envelope::placed_body(&first.call).unwrap();
    let opts = PutOpts::default();
    let store = backup.store.as_ref();
    let bak = PartitionRole::Backup;
    store.put_call(bak, "w0", &call_ref, body, &[], 120_000, 1, 0, &opts).await.unwrap();
    backup.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;

    backup.membership.remove("w0");

    // She holds the dead owner's 2xx: her INVITE's transaction ended with it,
    // and the 503 is a stray she discards (RFC 3261 §17.1.1.2), so nothing
    // comes from her until the hold ends.
    let node_addr = std::net::SocketAddr::from(super::test_support::NODE_SIP_ADDR);
    let before = requests_heard(proxy.as_ref(), Duration::from_secs(30)).await;
    assert!(before.is_empty(), "nothing before 64·T1: {} requests", before.len());
    assert!(backup.cdr.snapshot().is_empty(), "no CDR while the caller is held");
    let at_hold = requests_heard(proxy.as_ref(), Duration::from_secs(5)).await;
    let bye = at_hold.first().expect("the held dialog is BYEd");
    assert_eq!((bye.method().as_str(), bye.from().tag()), ("BYE", Some(tag.as_str())));
    let ok = generate_response(bye, 200, "OK", &GenerateResponseOpts::default()).unwrap();
    proxy.send_to(ok.image(), node_addr).await.unwrap();
    // The callee's CANCELled INVITE, whose 487 went to the node that sent the
    // CANCEL, is ended by the teardown's backstop.
    tokio::time::sleep(Duration::from_secs(40)).await;

    let cdrs: Vec<String> = backup.cdr.snapshot().into_iter().map(|r| r.call_ref).collect();
    assert_eq!(cdrs, std::slice::from_ref(&call_ref), "the call's one CDR");
    assert!(backup.core.router_ctx().state.peek(&call_ref).is_none(), "no copy is left");
    let kept = store.get_call(bak, "w0", &call_ref).await.unwrap();
    assert!(kept.is_none(), "the ended call is deleted");
}

/// The cluster key the backup and the proxy share.
fn cluster_key() -> sip_ids::SigningKey {
    sip_ids::SigningKey::new(&[7u8; 32]).expect("a 32-byte key")
}

/// The proxy's out-of-dialog OPTIONS telling the workers that `dead` reads
/// dead, signed under [`cluster_key`] (ADR-0050 §3).
fn dead_notice_options(dead: &str) -> Vec<u8> {
    let notice = sip_message::dead_notice::DeadNotice { ordinal: dead.into(), proxy: 9, seq: 1 };
    let fields = notice.signed_fields();
    let signature = cluster_key().sign(&fields.each_ref().map(Vec::as_slice));
    let value = notice.header_value(&signature).expect("a notice header");
    format!(
        "OPTIONS sip:127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dead-notice-1\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:proxy@10.0.0.1>;tag=proxy-tag\r\n\
         To: <sip:worker@127.0.0.2:5080>\r\n\
         Call-ID: dead-notice-1@10.0.0.1\r\n\
         CSeq: 1 OPTIONS\r\n\
         X-Worker-Dead: {value}\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The caller's ACK of the non-2xx final to her INVITE on `call`, sent under
/// the tag `to_tag` (RFC 3261 §17.1.1.3): one transaction with that INVITE.
fn ack_of_her_final(call: &Call, to_tag: &str) -> Vec<u8> {
    let inv = crate::test_call::caller_of(call);
    let ack = inv
        .thaw()
        .with_method(sip_message::Method::Ack)
        .set(inv.to().clone().with_tag(to_tag))
        .set(sip_message::header::CSeq::new(inv.cseq().seq(), sip_message::Method::Ack))
        .freeze()
        .expect("the ACK is complete");
    ack.image().to_vec()
}

/// A held caller whose call's primary a proxy reads dead, its endpoint still
/// in the set: the backup takes the call over at the verdict, and its copy is
/// the only node left to run the hold's deadline. Once her ACK of the non-2xx
/// clears the copy's last transaction, the copy is not shed: the held dialog
/// is BYEd at 64·T1, the call ends, and its CDR is left to the primary's
/// departure (ADR-0055 §4, §5).
#[tokio::test(start_paused = true)]
async fn a_held_caller_of_a_primary_read_dead_is_byed_by_the_backup() {
    use std::time::Duration;

    use sip_message::generators::{generate_response, GenerateResponseOpts};
    use sip_net::{BindUdpOpts, SignalingNetwork};

    use crate::store::{CallStore, PartitionRole, PutOpts};

    let started = tokio::time::Instant::now();
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let backup =
        super::test_support::node_on(&net, "w1", |c| c.cluster_key = Some(cluster_key()), vec![])
            .await;
    let proxy = net.bind_udp(BindUdpOpts::new("10.0.0.1:5060".parse().unwrap(), 64)).await.unwrap();
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    backup.membership.add(topology::Peer::new("w0", "w0"));
    let ctx = backup.core.router_ctx();
    let streams = ctx.peer_streams.as_ref().expect("replication streams");
    let flow_from_w0 = async {
        while streams.backup_run("w0").unwrap_or(0) == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), flow_from_w0).await.expect("a Backup flow");

    let first = bob_hangs_up_at(&node("w1").await);
    let (tag, _) = held(&first).expect("the caller dialog is held");
    let call_ref = first.call.call_ref.clone();
    let body = crate::store::envelope::placed_body(&first.call).unwrap();
    let opts = PutOpts::default();
    let store = backup.store.as_ref();
    let bak = PartitionRole::Backup;
    store.put_call(bak, "w0", &call_ref, body, &[], 120_000, 1, 0, &opts).await.unwrap();
    let node_addr = std::net::SocketAddr::from(super::test_support::NODE_SIP_ADDR);
    proxy.send_to(&dead_notice_options("w0"), node_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(backup.metrics.repl_takeover_hydrated_total(), 1, "taken over at the verdict");
    caller.send_to(&ack_of_her_final(&first.call, &tag), node_addr).await.unwrap();

    let before = requests_heard(
        proxy.as_ref(),
        started + Duration::from_secs(30) - tokio::time::Instant::now(),
    )
    .await;
    assert!(before.is_empty(), "nothing before 64·T1: {} requests", before.len());
    assert!(super::dead_verdict::primary_read_dead(ctx, &call_ref), "its primary reads dead");
    let at_hold = requests_heard(proxy.as_ref(), Duration::from_secs(5)).await;
    let bye = at_hold.first().expect("the held dialog is BYEd at 64·T1");
    assert_eq!((bye.method().as_str(), bye.from().tag()), ("BYE", Some(tag.as_str())));
    let ok = generate_response(bye, 200, "OK", &GenerateResponseOpts::default()).unwrap();
    proxy.send_to(ok.image(), node_addr).await.unwrap();
    tokio::time::sleep(Duration::from_secs(40)).await;

    assert!(backup.core.router_ctx().state.peek(&call_ref).is_none(), "no copy is left");
    assert!(backup.cdr.snapshot().is_empty(), "the CDR waits for the primary's departure");
}
