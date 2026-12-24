//! Two listeners over the simulated network, TLS between them.

use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::{CloseReason, Insecure};
use sip_net::types::SendErrorKind;
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint, UdpPacket};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_tls::{Destination, Tls, TlsSettings};
use sip_tls_testkit::Holder;

use crate::setup::*;

const THERE: &str = "a.boxes.example";

/// A listener [`HERE`] at `at(1)`, and one at `at(5)` that shows a certificate
/// for [`THERE`] and may connect to the first.
struct Pair {
    world: World,
    here: (Arc<Tls>, Box<dyn UdpEndpoint>),
    there: Box<dyn UdpEndpoint>,
}

async fn bound(
    net: &SimulatedSignalingNetwork,
    last: u8,
    settings: &TlsSettings,
) -> (Arc<Tls>, Box<dyn UdpEndpoint>) {
    let tls = Arc::new(Tls::new(settings, clock()).expect("serves"));
    let opts = BindStreamOpts::new(BindUdpOpts::new(at(last), 512)).secured_by(tls.clone());
    let endpoint = net.bind_stream(opts).await.expect("binds");
    (tls, endpoint)
}

impl Pair {
    async fn new() -> Self {
        let (world, net) = (World::new(), SimulatedSignalingNetwork::new(10));
        let here = bound(&net, 1, &world.settings()).await;
        let to_here = Destination {
            address: at(1),
            server_name: HERE.to_string(),
            peer: name("here"),
            authorities: vec![trusted("ours", &world.ours)],
            own: None,
        };
        let theirs = TlsSettings {
            destinations: vec![to_here],
            ..TlsSettings::new(
                own(&world.customers.issue(&Holder::of(&[THERE]))),
                vec![THERE.to_string()],
                vec![trusted("ours", &world.ours)],
                peers(&[("sip.here.example", "ours")]),
            )
        };
        let there = bound(&net, 5, &theirs).await.1;
        Self { world, here, there }
    }
}

async fn received(endpoint: &dyn UdpEndpoint) -> UdpPacket {
    let packet = tokio::time::timeout(Duration::from_secs(5), endpoint.recv()).await;
    packet.expect("a message arrives").expect("the endpoint is open")
}

fn message(body: usize) -> Vec<u8> {
    let head = format!("MESSAGE sip:a@192.0.2.1 SIP/2.0\r\nContent-Length: {body}\r\n\r\n");
    [head.into_bytes(), vec![b'x'; body]].concat()
}

#[tokio::test(start_paused = true)]
async fn messages_go_both_ways_on_the_connection_of_the_peer_that_opened_it() {
    let pair = Pair::new().await;
    let (_, here) = &pair.here;
    pair.there.send_to(&message(0), at(1)).await.expect("sends");
    let asked = received(&**here).await;
    assert_eq!(asked.raw.as_ref(), message(0));
    assert_eq!(asked.peer.as_ref().expect("a peer").name.as_str(), THERE);

    let on = asked.connection.expect("a connection");
    for body in [1, 16_384, 60_000] {
        here.send_on(&message(body), asked.src, on).await.expect("sends");
        let answer = received(&*pair.there).await;
        assert!(answer.raw.as_ref() == message(body), "{body} bytes arrive whole");
        assert_eq!(answer.peer.as_ref().expect("a peer").name.as_str(), "here");
    }
    let counts = here.stream_counters().expect("a stream endpoint");
    assert_eq!((counts.accepted, counts.dialled), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_peer_dismissed_by_new_settings_is_cut_and_not_let_in_again() {
    let pair = Pair::new().await;
    let (tls, here) = &pair.here;
    pair.there.send_to(&message(0), at(1)).await.expect("sends");
    let asked = received(&**here).await;
    let mut settings = pair.world.settings();
    settings.policy = peers(&[("b.boxes.example", "customers")]);
    tls.replace(&settings).expect("serves");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let counts = || here.stream_counters().expect("a stream endpoint");
    assert_eq!(counts().closed(CloseReason::PeerUnfit), 1);
    let on = asked.connection.expect("a connection");
    let refused = here.send_on(&message(0), asked.src, on).await.expect_err("no way back");
    assert_eq!(refused.kind, SendErrorKind::NotConnected);

    pair.there.send_to(&message(0), at(1)).await.expect("waits");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(counts().insecure(Insecure::Unnamed), 1);
    assert!(here.try_recv().is_none());
}
