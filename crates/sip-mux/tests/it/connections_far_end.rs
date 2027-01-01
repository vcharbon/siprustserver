//! What the system under test may do with its connections, a party on connections going on:
//! open one for each call, as fast as calls come, and be away for a while.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Transport;
use sip_mux::connections::{ByAddress, ConnectedParty, Happened, OverConnections};
use sip_mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};
use tokio::sync::watch;

use crate::wire::{called, first_line, invite_to_called, recv, sut, RECV};

/// A party's peers, each connection to it proving one name for the system, whatever port it
/// comes from.
struct Proven(ByAddress);

#[async_trait]
impl Securing for Proven {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        PeersByAddress.accept(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.0.connect(stream, ends, to).await
    }

    fn transport(&self) -> Transport {
        self.0.transport()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.0.expected(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.0.places(peer)
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        self.0.kept()
    }
}

/// The system at [`sut`] over TCP, and a party at [`called`] that keeps a connection to it.
struct Connected {
    sim: Arc<SimulatedSignalingNetwork>,
    system: Box<dyn UdpEndpoint>,
    core: Arc<MuxCore>,
    over: OverConnections,
}

async fn system(sim: &SimulatedSignalingNetwork) -> Box<dyn UdpEndpoint> {
    let opts = BindStreamOpts::new(BindUdpOpts::new(sut(), 64));
    sim.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await.expect("binds")
}

impl Connected {
    async fn new() -> Self {
        let sim = Arc::new(SimulatedSignalingNetwork::new(1));
        let system = system(&sim).await;
        let securing = Arc::new(Proven(ByAddress::new(&[sut()]).expect("named")));
        let party = ConnectedParty { at: called(), securing, listens: true };
        let over = OverConnections::new(sim.clone(), vec![party], Clock::test_at(0));
        let over = over.expect("apart");
        let specs = vec![EndpointSpec { addr: called(), role: Role::Callee }];
        let (correlation, clock) = (Correlation::header("X-Corr"), Clock::test_at(0));
        let core = MuxCore::bind_on(&over, specs, correlation, 64, 8, RECV, clock).await;
        let core = core.expect("binds");
        over.connected(&core).await.expect("connected");
        Self { sim, system, core, over }
    }
}

/// Five hundred calls in under a second, each on a connection of its own, the earlier ones
/// still open.
#[tokio::test(start_paused = true)]
async fn a_system_that_opens_a_connection_for_each_call_is_let_in() {
    const CALLS: u16 = 500;
    let connected = Connected::new().await;
    let net = connected.core.network(CallRouting::new("key").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 64)).await.expect("binds");
    let mut calls = Vec::new();
    for call in 0..CALLS {
        let from = SocketAddr::new(sut().ip(), 20_000 + call);
        let to_party = Arc::new(ByAddress::new(&[called()]).expect("named"));
        let opts = BindStreamOpts::new(BindUdpOpts::new(from, 16)).secured_by(to_party);
        let line = connected.sim.bind_stream(opts).await.expect("binds");
        let call_id = format!("{call}@192.0.2.1");
        let invite = invite_to_called("5550100", "5550100", &call_id, "X-Corr: key\r\n");
        line.send_to(&invite, called()).await.expect("sends");
        let taken = tokio::time::timeout(Duration::from_secs(1), recv(bob.as_ref())).await;
        let taken = taken.unwrap_or_else(|_| panic!("call {call} never reached the party"));
        assert!(first_line(&taken).starts_with("INVITE "));
        calls.push(line);
    }
    let (events, _) = connected.over.log().events();
    let its = events.iter().filter(|event| !event.is_own && event.happened == Happened::Opened);
    assert_eq!(its.count(), usize::from(CALLS));
}

/// However long it was away, the party is connected again a second after it is back.
#[tokio::test(start_paused = true)]
async fn a_party_is_connected_a_second_after_the_system_is_back() {
    for away in [5, 90, 600] {
        let Connected { sim, system: before, core, over } = Connected::new().await;
        drop(before);
        tokio::time::sleep(Duration::from_secs(away)).await;
        assert_eq!(over.log().open_now(), 0, "after {away} s");
        let _after = system(&sim).await;
        let back = tokio::time::timeout(Duration::from_millis(1_100), over.log().opened(1)).await;
        assert!(back.is_ok(), "the system was away {away} s");
        drop(core);
    }
}
