//! Parties of one mux on connections beside others on UDP: each address goes over what
//! it is stated on, a party that does not listen is called on the connection it opened,
//! and a connection carries each message once.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::Transport;
use sip_mux::connections::{ByAddress, ConnectedParty, Happened, OverConnections};
use sip_mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::Securing;
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};

use crate::wire::{called, callers, first_line, invite_to_called, recv, sut, Request, RECV};

const SOME: Duration = Duration::from_secs(5);

/// The system's address over TCP; [`sut`] is its own over UDP.
fn over_tcp() -> SocketAddr {
    "192.0.2.1:5070".parse().expect("an address")
}

fn by_address(to: &[SocketAddr]) -> Arc<dyn Securing> {
    Arc::new(ByAddress::new(to).expect("named"))
}

/// The system on both, and the mux whose `on_connections` go over TCP.
struct Mixed {
    core: Arc<MuxCore>,
    over: OverConnections,
    tcp: Box<dyn UdpEndpoint>,
    udp: Box<dyn UdpEndpoint>,
    sim: Arc<SimulatedSignalingNetwork>,
}

impl Mixed {
    /// `on_connections`: each party on TCP, and whether it listens.
    async fn new(on_connections: &[(SocketAddr, bool)]) -> Self {
        let sim = Arc::new(SimulatedSignalingNetwork::new(1));
        let opts = BindStreamOpts::new(BindUdpOpts::new(over_tcp(), 64));
        let tcp = sim.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await.expect("binds");
        let udp = sim.bind_udp(BindUdpOpts::new(sut(), 64)).await.expect("binds");
        let party = |(at, listens): &(SocketAddr, bool)| ConnectedParty {
            at: *at,
            securing: by_address(&[over_tcp()]),
            listens: *listens,
        };
        let parties = on_connections.iter().map(party).collect();
        let over = OverConnections::new(sim.clone(), parties, Clock::test_at(0)).expect("apart");
        let specs = vec![
            EndpointSpec { addr: callers(), role: Role::Caller },
            EndpointSpec { addr: called(), role: Role::Callee },
        ];
        let clock = Clock::test_at(0);
        let correlation = Correlation::header("X-Corr");
        let core = MuxCore::bind_on(&over, specs, correlation, 64, 8, RECV, clock).await;
        let core = core.expect("binds");
        over.connected(&core).await.expect("connected");
        Self { core, over, tcp, udp, sim }
    }

    /// Another peer over TCP, at `at`.
    async fn stranger(&self, at: &str) -> Box<dyn UdpEndpoint> {
        let opts = BindUdpOpts::new(at.parse().expect("an address"), 16);
        let opts = BindStreamOpts::new(opts).secured_by(by_address(&[called()]));
        self.sim.bind_stream(opts).await.expect("binds")
    }

    /// Every message but an OPTIONS `ep` takes within [`SOME`].
    async fn taken(ep: &dyn UdpEndpoint) -> Vec<String> {
        tokio::time::sleep(SOME).await;
        let lines = std::iter::from_fn(|| ep.try_recv()).map(|packet| first_line(&packet.raw));
        lines.filter(|line| !line.starts_with("OPTIONS ")).collect()
    }
}

fn caller_invite(to: SocketAddr, over: Transport) -> Vec<u8> {
    let invite = Request {
        method: "INVITE",
        ruri: &format!("sip:5550100@{to}"),
        via: callers(),
        call_id: "mixed@192.0.2.10",
        cseq: 1,
        from: "sip:5550199@192.0.2.10",
        to: "sip:5550100@192.0.2.1",
        to_tag: None,
        extra: "X-Corr: key\r\n",
    };
    let wire = String::from_utf8(invite.wire()).expect("text");
    wire.replace("SIP/2.0/UDP", &format!("SIP/2.0/{}", over.in_via())).into_bytes()
}

#[tokio::test(start_paused = true)]
async fn each_party_goes_over_what_it_is_stated_on() {
    for (caller_on_tcp, on) in [(true, callers()), (false, called())] {
        let mixed = Mixed::new(&[(on, true)]).await;
        let net = mixed.core.network(CallRouting::new("key").leg(called(), "bob"));
        let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.expect("binds");
        let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("binds");
        let expected = if caller_on_tcp {
            [Transport::Tcp, Transport::Udp]
        } else {
            [Transport::Udp, Transport::Tcp]
        };
        assert_eq!([alice.transport(), bob.transport()], expected);

        let (takes, sends) =
            if caller_on_tcp { (&mixed.tcp, &mixed.udp) } else { (&mixed.udp, &mixed.tcp) };
        let to = takes.local_addr();
        alice.send_to(&caller_invite(to, alice.transport()), to).await.expect("sends");
        let taken = Mixed::taken(takes.as_ref()).await;
        assert_eq!(taken, [format!("INVITE sip:5550100@{to} SIP/2.0")]);
        let invite = invite_to_called("5550100", "5550100", "in@192.0.2.1", "X-Corr: key\r\n");
        sends.send_to(&invite, called()).await.expect("sends");
        assert!(first_line(&recv(bob.as_ref()).await).starts_with("INVITE "));

        let (events, _) = mixed.over.log().events();
        let own: Vec<_> = events.iter().filter(|event| event.is_own).collect();
        assert_eq!(own.len(), 1, "one connection, of the party on TCP: {events:?}");
        assert_eq!((own[0].party, own[0].to), (on, over_tcp()));
        assert_eq!(mixed.over.log().refused(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_party_that_does_not_listen_is_called_on_its_own_connection_alone() {
    let mixed = Mixed::new(&[(called(), false)]).await;
    let net = mixed.core.network(CallRouting::new("key").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("binds");
    let invite = invite_to_called("5550100", "5550100", "in@192.0.2.1", "X-Corr: key\r\n");

    let stranger = mixed.stranger("192.0.2.77:5070").await;
    let _ = stranger.send_to(&invite, called()).await;
    tokio::time::sleep(SOME).await;
    assert!(bob.try_recv().is_none(), "nothing of a refused connection is read");
    let log = mixed.over.log();
    let refused = log.refused();
    assert!(refused >= 1, "{:?}", log.events());
    let (events, _) = log.events();
    let told = events.iter().filter(|event| event.happened == Happened::Refused);
    let told: Vec<_> = told.map(|event| (event.party, event.is_own)).collect();
    assert_eq!(told.len() as u64, refused);
    assert!(told.iter().all(|one| *one == (called(), false)), "{told:?}");

    mixed.tcp.send_to(&invite, called()).await.expect("sends");
    assert!(first_line(&recv(bob.as_ref()).await).starts_with("INVITE "));
    assert_eq!(log.refused(), refused, "the party's own connection is taken");
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_request_goes_again_over_udp_and_never_over_a_connection() {
    for (over_connections, copies) in [(true, 1..=1), (false, 3..=5)] {
        let parties = [(callers(), true)];
        let mixed = Mixed::new(if over_connections { &parties } else { &[] }).await;
        let takes = if over_connections { &mixed.tcp } else { &mixed.udp };
        let routing = CallRouting::new("key").leg(called(), "bob");
        let net = mixed.core.network_tuned(routing, 0.0, true, 1, None);
        let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.expect("binds");
        let to = takes.local_addr();
        alice.send_to(&caller_invite(to, alice.transport()), to).await.expect("sends");
        let taken = Mixed::taken(takes.as_ref()).await.len();
        assert!(copies.contains(&taken), "{taken} copies, over a connection: {over_connections}");
        assert!(net.awaits_peer(), "it is still held to its timeout");
        let settled = tokio::time::timeout(Duration::from_secs(60), net.peer_settled()).await;
        assert!(settled.is_ok() && !net.awaits_peer(), "64*T1 ends it, answered or not");
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_loses_nothing_where_every_datagram_is_lost() {
    for (over_connections, taken) in [(true, 1), (false, 0)] {
        let parties = [(callers(), true)];
        let mixed = Mixed::new(if over_connections { &parties } else { &[] }).await;
        let takes = if over_connections { &mixed.tcp } else { &mixed.udp };
        let routing = CallRouting::new("key").leg(called(), "bob");
        let net = mixed.core.network_tuned(routing, 1.0, false, 1, None);
        let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.expect("binds");
        let to = takes.local_addr();
        alice.send_to(&caller_invite(to, alice.transport()), to).await.expect("sends");
        assert_eq!(Mixed::taken(takes.as_ref()).await.len(), taken);
    }
}

#[tokio::test(start_paused = true)]
async fn two_parties_at_one_address_are_refused() {
    let party = ConnectedParty { at: called(), securing: by_address(&[sut()]), listens: true };
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let refused = OverConnections::new(sim, vec![party.clone(), party], Clock::test_at(0));
    assert_eq!(refused.err().as_deref(), Some("two parties on connections are at 192.0.2.20:5062"));
}
