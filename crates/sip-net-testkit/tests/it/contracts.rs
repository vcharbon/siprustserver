//! Contract decorators — recording capture, paranoid preconditions, and the
//! three-tier scoped audit.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext, Severity, Stamped};
use sip_net::BindUdpOpts;
use sip_net_testkit::{
    with_all_contracts, Fate, PeerAuditRule, RecvNote, ScopedAuditOptions, SignalingNetworkEvent,
    SimulatedSignalingNetwork, StreamBinds,
};
use tokio::time::timeout;

fn opts(addr: &str, queue_max: usize) -> BindUdpOpts {
    BindUdpOpts::new(addr.parse().unwrap(), queue_max)
}

fn sim() -> Arc<SimulatedSignalingNetwork> {
    Arc::new(SimulatedSignalingNetwork::new(0))
}

#[tokio::test]
async fn recording_captures_every_call() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder.clone(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network;

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    a.send_to(b"INVITE", b.local_addr()).await.unwrap();
    let _ = timeout(Duration::from_secs(1), b.recv()).await.unwrap();

    let events: Vec<_> =
        wrapped.recording.channel().snapshot().into_iter().map(|s| s.event).collect();

    let binds =
        events.iter().filter(|e| matches!(e, SignalingNetworkEvent::BindAcquire { .. })).count();
    assert_eq!(binds, 2);
    assert!(events.iter().any(|e| matches!(e, SignalingNetworkEvent::SendCalled { .. })));
    assert!(events.iter().any(|e| matches!(e, SignalingNetworkEvent::SendResult { .. })));
    assert!(events.iter().any(|e| matches!(e, SignalingNetworkEvent::RecvItem { .. })));
}

#[tokio::test]
#[should_panic(expected = "PA4_send_msgBuffer")]
async fn paranoid_rejects_empty_send() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let a = wrapped.network.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    // Empty buffer is a programmer error → defect (panic).
    let _ = a.send_to(b"", "10.0.0.2:5060".parse().unwrap()).await;
}

#[tokio::test]
#[should_panic(expected = "PA2_bindOpts_queueMax")]
async fn paranoid_rejects_zero_queue_max() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let _ = wrapped.network.bind_udp(opts("10.0.0.1:5060", 0)).await;
}

#[tokio::test]
async fn queue_leak_is_advisory_and_does_not_fail_close() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder.clone(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        false,
    );
    let net = wrapped.network.clone();

    {
        let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
        let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
        // Deliver a packet to b but never consume it.
        a.send_to(b"unread", b.local_addr()).await.unwrap();
        net.await_in_flight(Duration::from_secs(1)).await;
        // b drops here with depth 1 → advisory queueLeak.
    }

    // close() runs the layer-close audit. The per-bind queue leak is advisory,
    // so close() succeeds; but the (now-unbound) endpoint also leaves no
    // residual entry in queue_depths, so there's nothing deferred-fail.
    let res = wrapped.recording.close().await;
    assert!(res.is_ok(), "advisory queueLeak must not fail close: {res:?}");

    let leaks = recorder
        .anomalies()
        .into_iter()
        .filter(|a| a.kind == "queueLeak" && a.severity == Severity::Advisory)
        .count();
    assert_eq!(leaks, 1);
}

#[tokio::test]
async fn undeliverable_is_deferred_fail() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        false,
    );
    let net = wrapped.network.clone();

    {
        let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
        a.send_to(b"nowhere", "10.9.9.9:5060".parse().unwrap()).await.unwrap();
        net.await_in_flight(Duration::from_secs(1)).await;
    }

    let res = wrapped.recording.close().await;
    let err = res.expect_err("undeliverable packet must fail close");
    assert_eq!(err.check, "A2_undeliverable");
}

// A per-peer rule that flags any observed send. Used to exercise the
// deferred-fail tier and the real-run silencing.
struct NoSendRule;
impl PeerAuditRule for NoSendRule {
    fn name(&self) -> &'static str {
        "test.noSend"
    }
    fn check(&self, events: &[Stamped<SignalingNetworkEvent>], _bind_key: &str) -> Vec<String> {
        events
            .iter()
            .filter(|s| matches!(s.event, SignalingNetworkEvent::SendCalled { .. }))
            .map(|_| "a send was observed".to_string())
            .collect()
    }
}

#[tokio::test]
async fn peer_rule_fails_close_in_recorder_mode() {
    let recorder = Recorder::fake();
    let opts_audit = ScopedAuditOptions { rules: vec![Arc::new(NoSendRule)], ..Default::default() };
    let wrapped =
        with_all_contracts(sim(), recorder, RunContext::TestWithRecorder, opts_audit, false);
    let net = wrapped.network.clone();

    {
        let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
        a.send_to(b"x", "10.0.0.2:5060".parse().unwrap()).await.unwrap();
        // a drops → per-bind NoSendRule fires (deferred-fail).
    }

    let err = wrapped.recording.close().await.expect_err("peer rule violation must fail close");
    assert_eq!(err.check, "test.noSend");
}

#[tokio::test]
async fn real_run_silences_rules() {
    let recorder = Recorder::fake();
    let opts_audit = ScopedAuditOptions { rules: vec![Arc::new(NoSendRule)], ..Default::default() };
    // Same rule + same traffic, but RealRun → rules don't fire.
    let wrapped = with_all_contracts(sim(), recorder, RunContext::RealRun, opts_audit, false);
    let net = wrapped.network.clone();

    {
        let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
        a.send_to(b"x", "10.0.0.2:5060".parse().unwrap()).await.unwrap();
        net.await_in_flight(Duration::from_secs(1)).await;
    }

    assert!(wrapped.recording.close().await.is_ok());
}

// ---------------------------------------------------------------------------
// Record-at-demux: arrivals are recorded at DELIVERY
// into the inbox, consumption separately at recv — so a message the body never
// reads is still on the trace, distinguishably.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unconsumed_arrival_is_recorded_at_delivery_and_noted() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network.clone();

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    a.send_to(b"ACK sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;
    // b NEVER calls recv().

    let snapshot = wrapped.recording.channel().snapshot();
    assert!(
        snapshot.iter().any(|s| matches!(
            &s.event,
            SignalingNetworkEvent::RecvItem {
                disposition: sip_net::RecvDisposition::Delivered,
                ..
            }
        )),
        "arrival must be recorded at delivery, without any recv()"
    );
    assert!(
        !snapshot.iter().any(|s| matches!(&s.event, SignalingNetworkEvent::RecvConsumed { .. })),
        "no consumption marker without a recv()"
    );

    let entries = sip_net_testkit::to_sip_entries(&snapshot);
    let e = entries.iter().find(|e| e.raw.starts_with(b"ACK")).unwrap();
    assert!(e.delivered, "the wire fact is delivery");
    assert_eq!(e.recv_note, Some(sip_net_testkit::RecvNote::Unconsumed));

    // The audit view keeps the arrival (that is the whole point).
    assert!(snapshot
        .iter()
        .filter(|s| matches!(&s.event, SignalingNetworkEvent::RecvItem { .. }))
        .all(|s| sip_net_testkit::audit_visible_event(&s.event)));

    drop(b);
    drop(a);
}

#[tokio::test]
async fn consumed_arrival_pairs_with_its_consumption_marker() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network.clone();

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    a.send_to(b"OPTIONS sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    let _ = timeout(Duration::from_secs(1), b.recv()).await.unwrap();

    let snapshot = wrapped.recording.channel().snapshot();
    let item_seq = snapshot
        .iter()
        .find(|s| matches!(&s.event, SignalingNetworkEvent::RecvItem { .. }))
        .expect("arrival recorded")
        .seq;
    let consumed_seq = snapshot
        .iter()
        .find(|s| matches!(&s.event, SignalingNetworkEvent::RecvConsumed { .. }))
        .expect("consumption recorded")
        .seq;
    assert!(item_seq < consumed_seq, "arrival sequences before consumption");

    let entries = sip_net_testkit::to_sip_entries(&snapshot);
    let e = entries.iter().find(|e| e.raw.starts_with(b"OPTIONS")).unwrap();
    assert_eq!(e.recv_note, None, "a consumed message carries no note");
}

#[tokio::test]
async fn overflow_arrival_is_recorded_with_its_disposition() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network.clone();

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 1)).await.unwrap();
    a.send_to(b"NOTIFY one SIP/2.0\r\n", b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;
    a.send_to(b"NOTIFY two SIP/2.0\r\n", b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let snapshot = wrapped.recording.channel().snapshot();
    let dispositions: Vec<_> = snapshot
        .iter()
        .filter_map(|s| match &s.event {
            SignalingNetworkEvent::RecvItem { disposition, .. } => Some(*disposition),
            _ => None,
        })
        .collect();
    assert_eq!(
        dispositions,
        vec![sip_net::RecvDisposition::Delivered, sip_net::RecvDisposition::InboxOverflow],
        "the overflowed datagram is still a recorded arrival"
    );

    let entries = sip_net_testkit::to_sip_entries(&snapshot);
    let two = entries.iter().find(|e| e.raw.starts_with(b"NOTIFY two")).unwrap();
    assert_eq!(two.recv_note, Some(sip_net_testkit::RecvNote::InboxOverflow));
    assert!(two.delivered, "it arrived on the wire — overflow is inbox-side");

    // Overflow arrivals stay audit-visible (true wire), unlike modeled loss.
    assert!(sip_net_testkit::audit_visible_event(
        &snapshot
            .iter()
            .rfind(|s| matches!(&s.event, SignalingNetworkEvent::RecvItem { .. }))
            .unwrap()
            .event
    ));
}

/// A datagram the fabric loses is a `SendLost` on its sender's lane, after
/// its `SendCalled`: the ladder renders that send lost, and its
/// retransmission, the same bytes, delivered.
#[tokio::test]
async fn a_datagram_the_fabric_loses_is_recorded_lost_on_its_senders_lane() {
    let recorder = Recorder::fake();
    let first = std::sync::atomic::AtomicBool::new(true);
    let fabric = SimulatedSignalingNetwork::new(0).with_send_fate(Arc::new(move |_, _, _| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    }));
    let wrapped = with_all_contracts(
        Arc::new(fabric),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network.clone();

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    a.send_to(b"BYE sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    a.send_to(b"BYE sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let snapshot = wrapped.recording.channel().snapshot();
    let lost: Vec<_> = snapshot
        .iter()
        .filter_map(|s| match &s.event {
            SignalingNetworkEvent::SendLost { bind_key, to, msg } => {
                Some((bind_key.clone(), *to, msg.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        lost,
        vec![("10.0.0.1:5060".to_string(), b.local_addr(), b"BYE sip:x SIP/2.0\r\n".to_vec())]
    );

    let byes: Vec<_> = sip_net_testkit::to_sip_entries(&snapshot)
        .into_iter()
        .filter(|e| e.raw.starts_with(b"BYE"))
        .map(|e| (e.delivered, e.recv_note))
        .collect();
    assert_eq!(
        byes,
        vec![(false, Some(RecvNote::LossModel)), (true, Some(RecvNote::Unconsumed))],
        "the first send lost, its retransmission delivered"
    );
}

/// The loss watch is handed each `SendLost` as the send it records is lost,
/// once the recording holds it, and nothing for a datagram delivered.
#[tokio::test]
async fn the_loss_watch_is_handed_each_send_lost_once_recorded() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let fabric = SimulatedSignalingNetwork::new(0).with_send_fate(Arc::new(move |_, _, _| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    }));
    let wrapped = with_all_contracts(
        Arc::new(fabric),
        Recorder::fake(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (sink, channel) = (handed.clone(), wrapped.recording.channel());
    wrapped.recording.watch_losses(move |event| {
        let recorded = channel.snapshot().last().map(|s| s.event.clone());
        sink.lock().unwrap().push((event.clone(), recorded));
    });
    let net = wrapped.network.clone();

    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    a.send_to(b"BYE sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    a.send_to(b"BYE sip:x SIP/2.0\r\n", b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let lost = SignalingNetworkEvent::SendLost {
        bind_key: "10.0.0.1:5060".to_string(),
        to: b.local_addr(),
        msg: b"BYE sip:x SIP/2.0\r\n".to_vec(),
    };
    assert_eq!(*handed.lock().unwrap(), vec![(lost.clone(), Some(lost))]);
}

/// The SIP watch is handed each datagram as its sender's bind sends it and
/// again as its taker's is delivered it; one lost on its way is only sent.
#[tokio::test]
async fn the_sip_watch_is_handed_each_send_and_each_delivery() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let fabric = SimulatedSignalingNetwork::new(0).with_send_fate(Arc::new(move |_, _, _| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    }));
    let wrapped = with_all_contracts(
        Arc::new(fabric),
        Recorder::fake(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = handed.clone();
    wrapped.recording.watch_sip(move |seen| {
        sink.lock().unwrap().push((seen.at, seen.sent, seen.wire.to_vec()));
    });
    let net = wrapped.network.clone();
    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();
    let bye = b"BYE sip:x SIP/2.0\r\n".to_vec();
    a.send_to(&bye, b.local_addr()).await.unwrap();
    a.send_to(&bye, b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let sent = (a.local_addr(), true, bye.clone());
    let delivered = (b.local_addr(), false, bye);
    assert_eq!(*handed.lock().unwrap(), vec![sent.clone(), sent, delivered]);
}

#[test]
fn audit_view_hides_consumption_markers_and_modeled_loss() {
    use sip_net::{RecvDisposition, UdpPacket};
    let pkt =
        UdpPacket::unparsed(&b"BYE sip:x SIP/2.0\r\n"[..], "10.0.0.1:5060".parse().unwrap(), None);
    let item = |disposition| SignalingNetworkEvent::RecvItem {
        bind_key: "10.0.0.2:5060".to_string(),
        packet: pkt.clone(),
        disposition,
        wire: sip_net_testkit::WireStamp::of_bytes(b"BYE sip:x SIP/2.0\r\n"),
    };
    assert!(sip_net_testkit::audit_visible_event(&item(RecvDisposition::Delivered)));
    assert!(sip_net_testkit::audit_visible_event(&item(RecvDisposition::InboxOverflow)));
    assert!(!sip_net_testkit::audit_visible_event(&item(RecvDisposition::InboxClosed)));
    assert!(!sip_net_testkit::audit_visible_event(&item(RecvDisposition::LossModel)));
    assert!(!sip_net_testkit::audit_visible_event(&item(RecvDisposition::AbsorbedRetransmit)));
    assert!(!sip_net_testkit::audit_visible_event(&SignalingNetworkEvent::RecvConsumed {
        bind_key: "10.0.0.2:5060".to_string(),
        packet: pkt,
    }));
}

// ---------------------------------------------------------------------------
// The wire stamp: parse-once + §17.2 repeat mark at event production
// ---------------------------------------------------------------------------

const STAMPED_INVITE: &str = "INVITE sip:bob@10.0.0.2 SIP/2.0\r\n\
    Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-w0\r\n\
    From: <sip:alice@10.0.0.1>;tag=a1\r\n\
    To: <sip:bob@10.0.0.2>\r\n\
    Call-ID: w0\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

/// Every `RecvItem` on a bind's lane, in capture order.
fn recv_items(wrapped: &sip_net_testkit::WrappedNetwork) -> Vec<Stamped<SignalingNetworkEvent>> {
    wrapped
        .recording
        .channel()
        .snapshot()
        .into_iter()
        .filter(|s| matches!(&s.event, SignalingNetworkEvent::RecvItem { .. }))
        .collect()
}

fn wire_of(s: &Stamped<SignalingNetworkEvent>) -> &sip_net_testkit::WireStamp {
    match &s.event {
        SignalingNetworkEvent::RecvItem { wire, .. } => wire,
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn a_retransmitted_request_arrival_is_stamped_as_a_repeat_of_the_first() {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        false,
    );
    let net = wrapped.network.clone();
    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();

    a.send_to(STAMPED_INVITE.as_bytes(), b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;
    a.send_to(STAMPED_INVITE.as_bytes(), b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let recvs = recv_items(&wrapped);
    assert_eq!(recvs.len(), 2);
    let first = wire_of(&recvs[0]);
    assert!(first.parsed.is_some(), "the arrival is parsed once, at production");
    assert_eq!(first.repeat_of, None);
    let second = wire_of(&recvs[1]);
    assert_eq!(
        second.repeat_of,
        Some(recvs[0].seq),
        "the repeat mark names the first sighting's seq"
    );
}

/// `datagram`, which is no SIP message, sent twice between two binds of the
/// recording: two SIP arrivals stamped unparsed, neither a repeat, and no
/// media record.
async fn assert_two_unparsed_sip_arrivals(datagram: &[u8]) {
    let recorder = Recorder::fake();
    let wrapped = with_all_contracts(
        sim(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        false,
    );
    let net = wrapped.network.clone();
    let a = net.bind_udp(opts("10.0.0.1:5060", 64)).await.unwrap();
    let b = net.bind_udp(opts("10.0.0.2:5060", 64)).await.unwrap();

    a.send_to(datagram, b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;
    a.send_to(datagram, b.local_addr()).await.unwrap();
    net.await_in_flight(Duration::from_secs(1)).await;

    let recvs = recv_items(&wrapped);
    assert_eq!(recvs.len(), 2);
    for s in &recvs {
        let wire = wire_of(s);
        assert!(wire.parsed.is_none());
        assert_eq!(wire.repeat_of, None, "a datagram that keys nothing is never a repeat");
    }
    assert!(wrapped.recording.media().is_empty(), "no media record");
}

#[tokio::test]
async fn an_unparseable_arrival_is_stamped_unparsed_and_never_a_repeat() {
    assert_two_unparsed_sip_arrivals(b"garbage\r\n\r\n").await;
}

/// A first octet of 0x80 and twelve more make a datagram `rtp-wire` reads
/// as RTP; between two binds that are not media binds it is SIP all the
/// same.
#[tokio::test]
async fn a_datagram_that_reads_as_rtp_between_sip_binds_stays_a_sip_arrival() {
    assert_two_unparsed_sip_arrivals(b"\x80arbage\r\n\r\n\r\n").await;
}

/// A bind asked at port 0 is recorded under the socket it was given: its lane
/// key and its arrivals name the address its peers address it by, never the
/// port-0 placeholder.
#[tokio::test]
async fn a_port_zero_bind_is_recorded_under_the_address_it_was_given() {
    let wrapped = with_all_contracts(
        Arc::new(sip_net::RealSignalingNetwork::new()),
        Recorder::fake(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network;
    let a = net.bind_udp(opts("127.0.0.1:0", 64).with_lane_label("ep0")).await.unwrap();
    let b = net.bind_udp(opts("127.0.0.1:0", 64)).await.unwrap();
    b.send_to(b"OPTIONS", a.local_addr()).await.unwrap();
    let _ = timeout(Duration::from_secs(1), a.recv()).await.unwrap();

    let given = format!("{}#ep0", a.local_addr());
    let events: Vec<_> =
        wrapped.recording.channel().snapshot().into_iter().map(|s| s.event).collect();
    let acquired: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            SignalingNetworkEvent::BindAcquire { bind_key, .. } => Some(bind_key.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(acquired, vec![given.as_str(), b.local_addr().to_string().as_str()]);
    assert!(events.iter().any(|e| matches!(
        e,
        SignalingNetworkEvent::RecvItem { bind_key, .. } if *bind_key == given
    )));
}

const FRAMED: &[u8] = b"MESSAGE sip:b@192.0.2.2 SIP/2.0\r\nContent-Length: 0\r\n\r\n";

/// What the close finds after alice sent `message` to `to`, nobody reading.
async fn found_at_close(sip_over_streams: Option<StreamBinds>, message: &[u8], to: &str) -> String {
    let audit = ScopedAuditOptions { sip_over_streams, ..Default::default() };
    let wrapped =
        with_all_contracts(sim(), Recorder::fake(), RunContext::TestWithRecorder, audit, true);
    let alice = wrapped.network.bind_udp(opts("192.0.2.1:5060", 64)).await.unwrap();
    let _bob = wrapped.network.bind_udp(opts("192.0.2.2:5060", 64)).await.unwrap();
    alice.send_to(message, to.parse().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    wrapped.recording.close().await.expect_err("the close fails").check.to_string()
}

#[tokio::test(start_paused = true)]
async fn a_message_to_nobody_and_one_left_unread_fail_the_close_on_both_carriers() {
    for carrier in [None, Some(StreamBinds::all())] {
        assert_eq!(
            found_at_close(carrier.clone(), FRAMED, "192.0.2.77:5060").await,
            "A2_undeliverable"
        );
        assert_eq!(found_at_close(carrier, FRAMED, "192.0.2.2:5060").await, "A3_queueLeak");
    }
}

/// A message that states no length ends its connection.
#[tokio::test(start_paused = true)]
async fn a_message_a_connection_lost_fails_the_close() {
    let unframed = b"MESSAGE sip:b@192.0.2.2 SIP/2.0\r\n\r\n";
    let found = found_at_close(Some(StreamBinds::all()), unframed, "192.0.2.2:5060").await;
    assert_eq!(found, "A4_streamLoss");
}
