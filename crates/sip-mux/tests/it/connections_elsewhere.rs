//! A party's message sent while its own connection is down, and the system's own is up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_mux::connections::{ConnectedParty, OverConnections};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const PARTY: &str = "192.0.2.20:5070";
/// Where the system takes connections.
const SIDE: &str = "192.0.2.9:5060";
/// Where the connection the system opened comes from.
const ITS_OWN: &str = "192.0.2.9:5071";

fn at(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

/// One name for the system wherever it connects from, as a certificate gives, and one
/// connection kept to its side.
struct Named(watch::Sender<Arc<[PeerName]>>);

fn system() -> PeerName {
    PeerName::new(&PeersByAddress::name_of(at(SIDE))).expect("a name")
}

#[async_trait]
impl Securing for Named {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        PeersByAddress.accept(stream, ends).await
    }

    async fn connect(&self, s: ByteStream, e: Ends, to: &PeerName) -> Result<Secured, Insecure> {
        PeersByAddress.connect(s, e, to).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        PeersByAddress.expected(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        if *peer == system() {
            vec![at(SIDE)]
        } else {
            Vec::new()
        }
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        Some(self.0.subscribe())
    }
}

fn message(method: &str) -> Vec<u8> {
    let lines = [
        &format!("{method} sip:5550100@192.0.2.9 SIP/2.0"),
        &format!("Via: SIP/2.0/TCP {PARTY};branch=z9hG4bK{method}"),
        "From: <sip:a@192.0.2.20>;tag=1",
        "To: <sip:b@192.0.2.9>;tag=2",
        "Call-ID: one",
        &format!("CSeq: 2 {method}"),
        "Max-Forwards: 70",
        "Content-Length: 0",
        "\r\n",
    ];
    lines.join("\r\n").into_bytes()
}

/// The endpoint hands the message to the connection the system opened: it had one.
#[tokio::test(start_paused = true)]
async fn a_message_that_left_on_the_connection_the_system_opened_had_one() {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let securing = Arc::new(Named(watch::Sender::new(Arc::from(vec![system()]))));
    let party = ConnectedParty { at: at(PARTY), securing, listens: true };
    let over = OverConnections::new(sim.clone(), vec![party], clock.clone()).expect("one");
    let bind = |address: &str| {
        let opts = BindStreamOpts::new(BindUdpOpts::new(at(address), 16));
        sim.bind_stream(opts.secured_by(Arc::new(PeersByAddress)))
    };
    let side = bind(SIDE).await.expect("binds");
    let its_own = bind(ITS_OWN).await.expect("binds");
    let bound = over.bind_udp(BindUdpOpts::new(at(PARTY), 16)).await.expect("binds");
    let _ = its_own.send_to(&message("OPTIONS"), at(PARTY)).await;
    sleep(Duration::from_secs(1)).await;
    drop(side);
    sleep(Duration::from_secs(2)).await;

    let (bye, sent_ms) = (message("BYE"), clock.now_ms());
    bound.send_to(&bye, at(SIDE)).await.expect("taken");
    let came = timeout(Duration::from_millis(400), its_own.recv()).await;
    assert!(came.is_ok_and(|one| one.is_some()), "it goes at once to {ITS_OWN}");
    sleep(Duration::from_secs(3)).await;
    let had_none = over.log().had_no_connection((at(PARTY), at(SIDE)), &bye, sent_ms).is_some();
    assert!(!had_none, "{}", over.log().lines(0, 0));
}
