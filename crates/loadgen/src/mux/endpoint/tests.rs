//! A recorded call's sends through the mux endpoint, as its recording holds
//! them.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use layer_harness::{Recorder, RunContext, TransportKind};
use rfc_rules::loss::{Datagram as Copied, Fate, LossFacts, Side as Record};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{
    audit_wire_entries, recorded_loss_facts, to_sip_entries, RecordingSignalingNetwork, RecvNote,
    ScopedAuditOptions, SimulatedSignalingNetwork,
};

use crate::loss_store::LossStore;
use crate::mux::{CallRouting, CopyTap, Correlation, Datagram, EndpointSpec, Lane, MuxCore, Role};

const CALLER: &str = "127.0.0.1:5060";
const PEER: &str = "127.0.0.1:5070";

fn invite() -> Vec<u8> {
    format!(
        "INVITE sip:bob@{PEER} SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:alice@{CALLER}>\r\n\
         Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-l1\r\nX-Loadgen-Id: lgLOSS\r\n\
         Call-ID: loss-1@h\r\nFrom: <sip:alice@h>;tag=a1\r\nTo: <sip:bob@h>\r\nCSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A datagram the call's loss model drops on send never reaches its taker,
/// a peer outside the recording: the ladder and the audit's view of the wire
/// both hold it undelivered, lost to the loss model, as a drop on arrival is.
#[tokio::test(start_paused = true)]
async fn a_send_the_loss_model_drops_is_recorded_lost() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let lossy = core.network_tuned(CallRouting::new("lgLOSS"), 1.0, false, 7, None);
    let recording = RecordingSignalingNetwork::new(
        Arc::new(lossy),
        Recorder::with_clock(TransportKind::Fake, Clock::test_at(0)),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
    );
    let alice = recording.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();

    let events = recording.channel().snapshot();
    for (view, entries) in
        [("ladder", to_sip_entries(&events)), ("audit", audit_wire_entries(&events))]
    {
        let [entry] = entries.as_slice() else { panic!("{view}: {} entries", entries.len()) };
        let seen = (entry.start_line(), entry.delivered, entry.recv_note);
        assert_eq!(
            seen,
            ("INVITE sip:bob@127.0.0.1:5070 SIP/2.0".to_string(), false, Some(RecvNote::LossModel)),
            "{view}: the dropped INVITE is undelivered, lost to the loss model"
        );
    }
}

/// Every datagram the loss model drops reaches the call's loss-fact store and
/// its recording, the retransmit engine's re-sends included: the INVITE
/// dropped on its first send and again on its Timer A re-send is noted twice,
/// each time leaving the caller, and both providers state the same two lost
/// copies.
#[tokio::test(start_paused = true)]
async fn each_drop_of_a_send_and_its_resend_is_noted_and_recorded() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let store = LossStore::new(true, None);
    let lossy = core
        .network_tuned(CallRouting::new("lgLOSS"), 1.0, true, 7, None)
        .with_copy_tap(store.clone());
    let recording = RecordingSignalingNetwork::new(
        Arc::new(lossy),
        Recorder::with_clock(TransportKind::Fake, Clock::test_at(0)),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
    );
    let alice = recording.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;

    let lost = scenario_harness::realcall::LostMessage {
        leg: None,
        inbound: false,
        method: Some("INVITE".to_string()),
        status: None,
        cseq_method: "INVITE".to_string(),
        sdp: false,
        reliable: false,
        to_tag: String::new(),
        call_id: "loss-1@h".to_string(),
        from_tag: "a1".to_string(),
        cseq: 1,
        arrived_before: vec![],
    };
    let notes = store.notes().all();
    assert_eq!(notes, vec![lost.clone(), lost], "the first send and the Timer A re-send");
    let events = recording.channel().snapshot();
    let recorded = events
        .iter()
        .filter(|s| matches!(s.event, sip_net_testkit::SignalingNetworkEvent::SendLost { .. }))
        .count();
    assert_eq!(recorded, 2, "both drops on the recording");
    let copies = |facts: LossFacts| -> Vec<(String, String, Fate, Record)> {
        let copy = |d: Copied| (d.ident.src, d.ident.dst, d.fate, d.side);
        facts.datagrams.into_iter().map(copy).collect()
    };
    let lost = (CALLER.to_string(), PEER.to_string(), Fate::Lost, Record::Sender);
    let stated = copies(store.loss_facts());
    assert_eq!(stated, [lost.clone(), lost], "the store states both lost copies");
    assert_eq!(stated, copies(recorded_loss_facts(&events)), "as the recording does");
}

/// The 200 the peer sends to the caller's `method` request `cseq`.
fn ok(cseq: u32, method: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bK-l{cseq}{method}\r\n\
         Call-ID: loss-1@h\r\nFrom: <sip:alice@h>;tag=a1\r\nTo: <sip:bob@h>;tag=b1\r\n\
         CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A drop is noted with the responses the mux delivered to the endpoint
/// before it, in the network's order: the CANCEL's 200 delivered, then the
/// INVITE's 200 dropped in the same burst, is noted as lost after that 200
/// while the caller has yet to read it. The note leads the caller's reading
/// of the 200, so only the note's own record orders the two; the 200 the
/// caller reads carries the place its arrival took in the store, 1, after the
/// INVITE's send at 0.
#[tokio::test(start_paused = true)]
async fn a_drop_is_noted_after_the_responses_delivered_before_it() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let store = LossStore::new(true, None);
    let answer_lost = crate::TargetedDrop::final_response("INVITE", 1, crate::DropDir::Inbound);
    let lossy = core
        .network_tuned(CallRouting::new("lgLOSS"), 0.0, false, 7, Some(answer_lost))
        .with_copy_tap(store.clone());
    let bob = sim.bind_udp(BindUdpOpts::new(peer, 64)).await.unwrap();
    let alice = lossy.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();
    bob.send_to(&ok(1, "CANCEL"), caller).await.unwrap();
    bob.send_to(&ok(1, "INVITE"), caller).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let lost = store.notes().all();
    let [lost] = lost.as_slice() else { panic!("one drop: {lost:?}") };
    assert_eq!((lost.status, lost.cseq_method.as_str()), (Some(200), "INVITE"));
    assert_eq!(lost.arrived_before, vec![(200, "CANCEL".to_string())]);
    let read = alice.recv().await.expect("the CANCEL's 200, still unread");
    assert_eq!(read.raw[..], ok(1, "CANCEL")[..]);
    assert_eq!(read.place, Some(1));
}

/// The ACK alice sends for her INVITE's final, carrying the call's key.
fn ack() -> Vec<u8> {
    format!(
        "ACK sip:bob@{PEER} SIP/2.0\r\nMax-Forwards: 70\r\n\
         Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-l1\r\nX-Loadgen-Id: lgLOSS\r\n\
         Call-ID: loss-1@h\r\nFrom: <sip:alice@h>;tag=a1\r\nTo: <sip:bob@h>;tag=b1\r\nCSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A copy tap that notes the method or status of each datagram leaving for
/// the wire, in order: a copy sent delivered as it is sent, a held one or a
/// duplicate as it departs.
#[derive(Default)]
struct DepartureLog(Mutex<Vec<String>>);

impl DepartureLog {
    fn note(&self, d: &Datagram<'_>) {
        let id = d.id();
        let what = id.method.map(str::to_string).or(id.status.map(|s| s.to_string()));
        self.0.lock().unwrap().push(what.unwrap_or_default());
    }

    fn left(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl CopyTap for DepartureLog {
    fn sent(&self, _: &Lane, d: &Datagram<'_>, _: SocketAddr, fate: Fate) {
        if fate == Fate::Delivered {
            self.note(d);
        }
    }

    fn received(&self, _: &Lane, _: &Datagram<'_>, _: SocketAddr, _: Fate) -> Option<u64> {
        None
    }

    fn departed(&self, _: &Lane, d: &Datagram<'_>, _: SocketAddr) {
        self.note(d);
    }

    fn arrived(&self, _: &Lane, _: &Datagram<'_>) {}
}

/// The departure log of a call `network` builds.
fn departures(network: crate::mux::MuxNetwork) -> (crate::mux::MuxNetwork, Arc<DepartureLog>) {
    let log = Arc::new(DepartureLog::default());
    (network.with_copy_tap(log.clone()), log)
}

/// A send the loss model drops never departs; the engine's Timer A re-send
/// of it does, when it leaves.
#[tokio::test(start_paused = true)]
async fn a_dropped_send_never_departs_and_its_resend_does() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let first_lost = crate::TargetedDrop::request("INVITE", 1, crate::DropDir::Outbound);
    let (lossy, log) =
        departures(core.network_tuned(CallRouting::new("lgLOSS"), 0.0, true, 7, Some(first_lost)));
    let alice = lossy.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();
    assert!(log.left().is_empty(), "the dropped first copy never left");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(log.left(), ["INVITE"], "the Timer A re-send left");
}

/// A datagram the loss model holds departs when its hold ends: an ACK held,
/// a request sent after it leaves first.
#[tokio::test(start_paused = true)]
async fn a_held_send_departs_when_its_hold_ends() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let held = crate::mux::NetFaults {
        late_rate: 1.0,
        late_max: Duration::from_millis(300),
        ..Default::default()
    };
    let tuned = core.network_tuned(CallRouting::new("lgLOSS"), 0.0, false, 7, None);
    let (lossy, log) = departures(tuned.with_faults(held));
    let alice = lossy.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&ack(), peer).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();
    assert_eq!(log.left(), ["INVITE"], "the held ACK has not left yet");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(log.left(), ["INVITE", "ACK"], "the ACK left when its hold ended");
}

/// The request `method` alice sends on `call_id` under tags of no dialog, and
/// the peer's 481 to it.
fn stray_and_481(method: &str, call_id: &str) -> (Vec<u8>, Vec<u8>) {
    let heads = format!(
        "Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-s1\r\nCall-ID: {call_id}\r\n\
         From: <sip:alice@h>;tag=s1\r\nTo: <sip:bob@h>;tag=s2\r\nCSeq: 2 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let request = format!("{method} sip:bob@{PEER} SIP/2.0\r\nMax-Forwards: 70\r\n{heads}");
    let refusal = format!("SIP/2.0 481 Call/Transaction Does Not Exist\r\n{heads}");
    (request.into_bytes(), refusal.into_bytes())
}

/// A request a caller sends past its INVITE on a Call-ID no endpoint holds
/// draws its answer back to that caller, never to the orphans; a request on a
/// Call-ID it holds changes nothing.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stray_on_a_fresh_call_id_draws_its_answer_back() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let network = core.network_tuned(CallRouting::new("lgLOSS"), 0.0, false, 7, None);
    let bob = sim.bind_udp(BindUdpOpts::new(peer, 64)).await.unwrap();
    let alice = network.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    alice.send_to(&invite(), peer).await.unwrap();
    for call_id in ["stray-1@h", "loss-1@h"] {
        let (stray, refusal) = stray_and_481("BYE", call_id);
        alice.send_to(&stray, peer).await.unwrap();
        bob.send_to(&refusal, caller).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(1), alice.recv()).await;
        let read = read.ok().flatten().expect("the stray's 481");
        assert_eq!(read.raw[..], refusal[..], "{call_id}");
    }
}

/// A simulated UA's 2xx to an INVITE may be held: on a mux that holds every
/// datagram it may, it departs when its hold ends, never as it is sent.
#[tokio::test(start_paused = true)]
async fn a_uas_2xx_to_an_invite_is_held() {
    let (caller, peer): (SocketAddr, SocketAddr) = (CALLER.parse().unwrap(), PEER.parse().unwrap());
    let sim = SimulatedSignalingNetwork::new(1);
    let core = MuxCore::bind_on(
        &sim,
        vec![EndpointSpec { addr: caller, role: Role::Caller }],
        Correlation::header("X-Loadgen-Id"),
        64,
        4,
        Duration::from_secs(5),
        Clock::test_at(0),
    )
    .await
    .unwrap();
    let held = crate::mux::NetFaults {
        late_rate: 1.0,
        late_max: Duration::from_millis(300),
        ..Default::default()
    };
    let tuned = core.network_tuned(CallRouting::new("lgLOSS"), 0.0, false, 7, None);
    let (lossy, log) = departures(tuned.with_faults(held));
    let ua = lossy.bind_udp(BindUdpOpts::new(caller, 64)).await.unwrap();
    ua.send_to(&ok(1, "INVITE"), peer).await.unwrap();
    assert!(log.left().is_empty(), "the held 2xx has not left yet");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(log.left(), ["200"], "the 2xx left when its hold ended");
}
