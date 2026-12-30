//! What is counted of the connections of each peer, and under whose name.

use sip_message::Transport;
use sip_net::listeners;
use sip_net::traffic::{DialResult, Direction, MessageKind, OpenedBy};
use sip_net::types::PreIngressAction;
use sip_net::PeerAt;

use super::held::Held;
use super::*;

const IN: (Transport, OpenedBy) = (Transport::Tls, OpenedBy::Peer);
const OUT: (Transport, OpenedBy) = (Transport::Tls, OpenedBy::ThisSide);

#[tokio::test(start_paused = true)]
async fn a_peers_connections_are_counted_under_its_name_until_they_end() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let (first, second) = (guarded.peer(7, "alice\n").await, guarded.peer(8, "alice\n").await);
    let _bob = guarded.peer(9, "bob\n").await;
    elapse(100).await;
    let (alice, bob) =
        (guarded.traffic.of(Some(&name("alice"))), guarded.traffic.of(Some(&name("bob"))));
    assert_eq!((alice.open_now(IN), bob.open_now(IN)), (2, 1), "from any address");
    assert_eq!(alice.open_now(OUT), 0);

    drop(first);
    elapse(100).await;
    guarded.dismissed.notify_waiters();
    elapse(100).await;
    assert_eq!((alice.open_now(IN), alice.opened_so_far(IN), bob.open_now(IN)), (0, 2, 0));
    assert_eq!(alice.closed_for(IN, CloseReason::PeerClosed), 1);
    assert_eq!(alice.closed_for(IN, CloseReason::PeerUnfit), 1);
    drop(second);
}

/// Whoever is refused chose what it claims: it is counted by the endpoint, and no
/// label is made of it.
#[tokio::test(start_paused = true)]
async fn a_connection_refused_adds_no_label() {
    let limits =
        StreamLimits { max_securing: 1, max_securing_unknown: 1, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    for (last, line) in [(2, "no name\n"), (3, "panic\n")] {
        let _refused = guarded.peer(last, line).await;
        elapse(50).await;
    }
    let _silent = guarded.peer(4, "").await;
    elapse(50).await;
    let _crowded = guarded.peer(5, "").await;
    elapse(6_000).await;
    for why in [Insecure::Unnamed, Insecure::Fault, Insecure::Slow, Insecure::Crowded] {
        assert_eq!(guarded.counts().insecure(why), 1, "{why:?}");
    }
    assert_eq!(guarded.traffic.prometheus_text().lines().find(|l| !l.starts_with('#')), None);
}

#[tokio::test(start_paused = true)]
async fn a_dial_is_counted_for_the_peer_expected_with_why_it_failed() {
    for (answer, result) in [
        (Some("trunk\n"), DialResult::Opened),
        (Some("mallory\n"), DialResult::Insecure(Insecure::Unnamed)),
        (Some(""), DialResult::Insecure(Insecure::Slow)),
        (None, DialResult::NotConnected),
    ] {
        let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
        let listening = match answer {
            Some(_) => Some(guarded.net.streams().listen(at(5)).await.expect("listens")),
            None => None,
        };
        guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
        let mut end = None;
        if let (Some(trunk), Some(answer)) = (&listening, answer) {
            let mut dialled = dialled(&**trunk).await;
            dialled.write_all(answer.as_bytes()).await.expect("writes");
            end = Some(dialled);
        }
        elapse(6_000).await;
        let trunk = guarded.traffic.of(Some(&name("trunk")));
        let opened = u64::from(result == DialResult::Opened);
        assert_eq!(trunk.dials(result), 1, "{answer:?}");
        assert_eq!((trunk.open_now(OUT), trunk.open_now(IN)), (opened, 0), "{answer:?}");
        assert_eq!(trunk.messages_unreached(), 1 - opened, "{answer:?}");
        let text = guarded.traffic.prometheus_text();
        assert!(!text.contains("mallory"), "what an impostor claims is no label: {text}");
        drop(end);
    }
}

/// Each listener tells of itself under the name its configuration gives it, a peer
/// refused by nothing it claimed or came from.
#[tokio::test(start_paused = true)]
async fn a_listener_tells_what_it_secured_and_refused_under_its_own_name() {
    let limits =
        StreamLimits { max_securing: 2, max_securing_unknown: 2, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    let mut alice = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let _refused = guarded.peer(8, "mallory@evil\n").await;
    elapse(50).await;
    let _silent = guarded.peer(9, "").await;
    elapse(50).await;
    alice.write_all(message(2).as_bytes()).await.expect("writes");
    elapse(50).await;
    let secured: Arc<dyn UdpEndpoint> = guarded.listener.into();
    let plain = BindStreamOpts::new(BindUdpOpts::new(at(20), 64));
    let plain = Arc::from(guarded.net.bind_stream(plain).await.expect("binds"));
    let datagrams = guarded.net.bind_udp(BindUdpOpts::new(at(21), 64)).await.expect("binds");
    let all = [
        ("trunks".to_string(), secured),
        ("plain".to_string(), plain),
        ("datagrams".to_string(), Arc::from(datagrams)),
    ];
    let text = listeners::prometheus_text(&all);
    for family in listeners::FAMILIES {
        assert_eq!(family.check(&text), Ok(()));
    }
    let family = "sip_net_listener";
    for line in [
        "_handshakes_total{listener=\"trunks\",result=\"secured\"} 1",
        "_handshakes_total{listener=\"trunks\",result=\"unnamed\"} 1",
        "_securing{listener=\"trunks\"} 1",
        "_securing_max{listener=\"trunks\"} 2",
        "_queue_depth{listener=\"trunks\"} 2",
        "_queue_depth{listener=\"plain\"} 0",
        "_queue_max{listener=\"plain\"} 64",
    ] {
        assert!(text.contains(&format!("{family}{line}\n")), "{line}:\n{text}");
    }
    for absent in ["mallory", "192.0.2.", "datagrams", "_securing{listener=\"plain\"}"] {
        assert!(!text.contains(absent), "{absent}:\n{text}");
    }
}

/// The overload brake ends a message before any consumer has it: the peer that sent
/// too much is seen all the same.
#[tokio::test(start_paused = true)]
async fn what_the_brake_ends_counts_for_the_peer_that_sent_it() {
    let traffic = Arc::new(Traffic::default());
    let mut bind = BindUdpOpts::new(at(SERVER), 512);
    bind.pre_ingress = Some(Arc::new(|arrival, to, _| {
        let raw = String::from_utf8_lossy(arrival.raw());
        assert!(!raw.contains("CSeq: 3 "), "a defect of the brake");
        if raw.contains("CSeq: 1 ") {
            let datagram = b"SIP/2.0 503 Busy\r\nContent-Length: 0\r\n\r\n".to_vec();
            return PreIngressAction::Reply { datagram, to };
        }
        PreIngressAction::Drop
    }));
    let opts = BindStreamOpts::new(bind).counted_in(traffic.clone());
    let net = SimulatedSignalingNetwork::new(10);
    let listener = net.bind_stream(opts.secured_by(Arc::new(Doorman::default()))).await;
    let listener: Arc<dyn UdpEndpoint> = listener.expect("binds").into();
    let mut alice = net.streams().connect(at(7), at(SERVER)).await.expect("connects");
    let sent = format!("alice\n{}{}{}", message(1), message(2), message(3));
    alice.write_all(sent.as_bytes()).await.expect("writes");
    assert!(heard(&mut alice).await.starts_with("SIP/2.0 503 "));

    let row = traffic.of(Some(&name("alice")));
    let count = |way, line: &str| {
        row.messages(Transport::Tls, way, MessageKind::of_written(line.as_bytes()))
    };
    assert_eq!(count(Direction::In, "MESSAGE sip:a SIP/2.0"), 2, "the third is its consumer's");
    assert_eq!(count(Direction::Out, "SIP/2.0 503 Busy"), 1);
    let text = listeners::prometheus_text(&[("trunks".to_string(), listener)]);
    for (action, count) in [("dropped", 1), ("panicked", 1), ("replied", 1), ("reply_failed", 0)] {
        let of = format!("{{listener=\"trunks\",action=\"{action}\"}} {count}\n");
        assert!(text.contains(&format!("sip_net_listener_pre_ingress_total{of}")), "{of}{text}");
    }
}

/// A peer this side has yet to reach is counted by name from its first message on.
#[tokio::test(start_paused = true)]
async fn a_peer_being_dialled_has_its_label_and_one_expected_nowhere_has_none() {
    let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
    let _listening = guarded.net.streams().listen(at(5)).await.expect("listens");
    let send = |who: &str, to: SocketAddr| {
        let to_peer = Recipient::Peer(PeerAt { name: name(who), last_at: None, or_on: Vec::new() });
        let listener = &guarded.listener;
        async move { listener.send_on(message(1).as_bytes(), to, &to_peer).await }
    };
    send("trunk", at(5)).await.expect("waits");
    assert_eq!(guarded.traffic.label(&name("trunk")), "trunk", "as soon as it is dialled");
    assert!(not_connected(send("ghost", at(5)).await));
    assert_eq!(guarded.traffic.label(&name("ghost")), "_overflow");
}

/// A fault in telling the certificate's end hides that figure alone.
#[tokio::test(start_paused = true)]
async fn a_certificates_end_that_cannot_be_told_hides_nothing_else() {
    let net = SimulatedSignalingNetwork::new(0);
    let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512));
    let listener = net.bind_stream(opts.secured_by(Arc::new(Held::default()))).await;
    let text = listeners::prometheus_text(&[("trunks".into(), listener.expect("binds").into())]);
    assert!(text.contains("sip_net_listener_queue_max{listener=\"trunks\"} 512\n"), "{text}");
    assert!(!text.contains("certificate_end_seconds{"), "{text}");
}
