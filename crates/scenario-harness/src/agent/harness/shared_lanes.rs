//! A session over a caller-built simulated fabric, one over a fabric that
//! fails, holds or loses chosen datagrams, and a SUT endpoint on a lane of its
//! own: the seams several SUT instances serving one shared address, a node
//! cut off, or a path that reorders or loses, need.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use layer_harness::{NetworkTag, TransportKind};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::StreamBinds;

use super::{Harness, RECV_TIMEOUT, SUT_QUEUE_MAX};
use crate::carrier::Carrier;
use crate::SIMULATED_TRANSIT_DELAY_MS;

impl Harness {
    /// A session over a caller-built simulated fabric, which the caller may
    /// keep a clone of to steer it while the run goes on (a shared address,
    /// [`sip_net_testkit::SimulatedSignalingNetwork::share_address`]).
    pub fn with_simulated_network(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
    ) -> Self {
        let carrier = Carrier::asked_over(&net);
        Self::on_simulated(scenario_name, net, carrier)
    }

    /// [`with_transit_delay`](Self::with_transit_delay) for a scenario that counts
    /// on a hop-by-hop resend, which nothing is over connections (RFC 3261
    /// §17): it keeps UDP.
    pub fn with_hop_resends(scenario_name: impl Into<String>, transit_delay_ms: u64) -> Self {
        let reason = "its scenario counts on a resend";
        Self::over_datagrams(scenario_name, transit_delay_ms, reason)
    }

    /// [`with_transit_delay`](Self::with_transit_delay) for a scenario whose
    /// subject is what a datagram alone does or states: it keeps UDP, for
    /// `reason`.
    pub fn over_datagrams(
        scenario_name: impl Into<String>,
        transit_delay_ms: u64,
        reason: &'static str,
    ) -> Self {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(transit_delay_ms.max(1));
        Self::with_simulated_network(scenario_name, net.datagrams_only(reason))
    }

    /// [`new`](Self::new) for a scenario that needs peers nobody authenticates,
    /// for `reason` ([`unnamed_peers`]): its SIP is never over TLS.
    ///
    /// [`unnamed_peers`]: sip_net_testkit::SimulatedSignalingNetwork::unnamed_peers
    pub fn of_unnamed_peers(scenario_name: impl Into<String>, reason: &'static str) -> Self {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS);
        Self::with_simulated_network(scenario_name, net.unnamed_peers(reason))
    }

    /// [`with_simulated_network`](Self::with_simulated_network), its SIP over
    /// connections whatever the environment asks.
    pub fn over_connections(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
    ) -> Self {
        Self::on_simulated(scenario_name, net, Carrier::Connections)
    }

    /// [`over_connections`](Self::over_connections), each peer known by its
    /// address ([`PeersByAddress`](sip_net_testkit::PeersByAddress)).
    pub fn over_connections_of_known_peers(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
    ) -> Self {
        Self::on_simulated(scenario_name, net, Carrier::KnownPeers)
    }

    /// [`with_simulated_network`](Self::with_simulated_network), its SIP over
    /// connections at `addrs` and over UDP elsewhere, whatever the environment
    /// asks.
    pub fn over_connections_at(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        addrs: &[&str],
    ) -> Self {
        Self::on_simulated(scenario_name, net, Carrier::ConnectionsAt(parsed(addrs)))
    }

    /// [`over_connections_at`](Self::over_connections_at), each peer known by its
    /// address on those connections.
    pub fn over_connections_of_known_peers_at(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        addrs: &[&str],
    ) -> Self {
        Self::on_simulated(scenario_name, net, Carrier::KnownPeersAt(parsed(addrs)))
    }

    /// [`over_connections`](Self::over_connections), those of the listener at each
    /// address secured by what `securing` gives it.
    pub fn over_connections_secured_by(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        securing: sip_net_testkit::SecuringAt,
    ) -> Self {
        Self::on_streams(scenario_name, net, Some(StreamBinds::all().secured(securing)))
    }

    /// [`over_connections_at`](Self::over_connections_at), those of the listener at
    /// each of `addrs` secured by what `securing` gives it.
    pub fn over_connections_secured_by_at(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        securing: sip_net_testkit::SecuringAt,
        addrs: &[&str],
    ) -> Self {
        let binds = StreamBinds::at(parsed(addrs)).secured(securing);
        Self::on_streams(scenario_name, net, Some(binds))
    }

    /// [`with_network_and_clock`](Self::with_network_and_clock), its SIP over
    /// connections at the binds `streams` names and over UDP elsewhere, whatever
    /// the environment asks. On real sockets a connection comes from a port of
    /// the system's choice at its party's IP: what arrives on it is recorded
    /// from that port, which is on no lane, and what its party sent there from
    /// the party's own address, so a message between two parties of this harness
    /// is recorded once as sent and once as arrived.
    pub fn with_network_and_streams(
        scenario_name: impl Into<String>,
        network: Arc<dyn SignalingNetwork>,
        streams: StreamBinds,
        clock: Clock,
        transport_kind: TransportKind,
        recv_timeout: Duration,
    ) -> Self {
        let name = scenario_name.into();
        Self::build(name, network, Some(streams), clock, transport_kind, recv_timeout)
    }

    /// [`over_connections`](Self::over_connections), at `addrs` alone where it names any,
    /// the peers of each listener told apart by the trust zones `zone_of` gives.
    pub fn over_connections_of_zones(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        zone_of: sip_net::stream::TrustZoneOf,
        addrs: Option<&[&str]>,
    ) -> Self {
        let binds = addrs.map_or_else(StreamBinds::all, |addrs| StreamBinds::at(parsed(addrs)));
        Self::on_streams(scenario_name, net, Some(binds.zoned_by(zone_of)))
    }

    fn on_simulated(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        carrier: Carrier,
    ) -> Self {
        let streams = carrier.stream_binds(net.streams());
        Self::on_streams(scenario_name, net, streams)
    }

    fn on_streams(
        scenario_name: impl Into<String>,
        net: sip_net_testkit::SimulatedSignalingNetwork,
        streams: Option<StreamBinds>,
    ) -> Self {
        net.streams().time_as_datagrams();
        let sim: Arc<dyn SignalingNetwork> = Arc::new(net);
        let clock = Clock::test_at(0);
        Self::build(scenario_name.into(), sim, streams, clock, TransportKind::Fake, RECV_TIMEOUT)
    }

    /// Like [`with_transit_delay`](Harness::with_transit_delay), plus an optional
    /// per-pair send-fault injector on the simulated fabric: a `fault(src, dst)`
    /// that answers `Some(reason)` fails that send, so the datagram never leaves
    /// its endpoint. The seam a scenario uses to cut a node off the signalling
    /// plane while its process keeps running and keeps firing its own timers.
    pub fn with_transit_delay_and_send_fault(
        scenario_name: impl Into<String>,
        transit_delay_ms: u64,
        fault: Option<sip_net_testkit::SendFault>,
    ) -> Self {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(transit_delay_ms.max(1));
        let net = match fault {
            Some(fault) => net.with_send_fault(fault),
            None => net,
        };
        Self::with_simulated_network(scenario_name, net)
    }

    /// Like [`with_transit_delay`](Harness::with_transit_delay), plus a
    /// per-datagram hold on the simulated fabric: a datagram `delay` holds
    /// arrives that much later than the transit, so one its sender put on the
    /// wire after it may arrive first. The seam a scenario reorders a path's
    /// datagrams through while every party stays compliant at its send.
    pub fn with_transit_delay_and_send_delay(
        scenario_name: impl Into<String>,
        transit_delay_ms: u64,
        delay: sip_net_testkit::SendDelay,
    ) -> Self {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(transit_delay_ms.max(1));
        Self::with_simulated_network(scenario_name, net.with_send_delay(delay))
    }

    /// Like [`with_transit_delay`](Harness::with_transit_delay), plus a
    /// per-datagram fate on the simulated fabric ([`sip_net_testkit::Fate`]):
    /// the losses and holds an unreliable transport makes, which every
    /// party's transaction layer must ride out (RFC 3261 §17, §18). The run
    /// declares a loss model: [`note_losses`](Self::note_losses) notes each
    /// datagram lost to or from a call's party for its goals and endings;
    /// [`serve_parties_until`](Self::serve_parties_until)
    /// sends what the parties' timers owe and waits out the SUT's own 64·T1
    /// give-up; a UA's CSeq out of sequence that a recorded loss explains is
    /// no finding, nor is a retransmission crossing the end of its dialog
    /// after the recorded loss of its first copy
    /// ([`LossVantage::from_wire`](crate::dialogs::LossVantage::from_wire)).
    pub fn with_transit_delay_and_send_fate(
        scenario_name: impl Into<String>,
        transit_delay_ms: u64,
        fate: sip_net_testkit::SendFate,
    ) -> Self {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(transit_delay_ms.max(1));
        let mut h = Self::with_simulated_network(scenario_name, net.with_send_fate(fate));
        h.lossy = true;
        h
    }

    /// [`bind_sut_with_roles`](Self::bind_sut_with_roles) on the lane
    /// `addr#label`: one of several SUT endpoints serving one shared address
    /// keeps a ladder column and an audit stream of its own.
    pub async fn bind_sut_on_lane(
        &self,
        name: impl Into<String>,
        addr: &str,
        label: &str,
        roles: HashSet<sip_net::UaRole>,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        let addr: SocketAddr = addr.parse().unwrap_or_else(|e| panic!("bad addr {addr:?}: {e}"));
        self.addrs.note_bound(addr);
        self.recorder.register_lane_keyed(format!("{addr}#{label}"), addr, name, NetworkTag::Core);
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX).with_roles(roles).with_lane_label(label);
        let ep =
            self.network.bind_udp(opts).await.unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        (ep, addr)
    }
}

impl Harness {
    /// `endpoint`, a SUT's made outside this harness, recorded and judged on the lane
    /// `addr#label` as one the harness binds is, `addr` being its address.
    pub fn adopt_sut(
        &self,
        name: impl Into<String>,
        endpoint: Box<dyn UdpEndpoint>,
        label: &str,
        roles: HashSet<sip_net::UaRole>,
    ) -> Box<dyn UdpEndpoint> {
        let addr = endpoint.local_addr();
        self.recorder.register_lane_keyed(format!("{addr}#{label}"), addr, name, NetworkTag::Core);
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX).with_roles(roles).with_lane_label(label);
        self.network.adopt(endpoint, &opts)
    }

    /// The network this harness binds on, recorded and judged.
    pub fn signalling(&self) -> Arc<dyn SignalingNetwork> {
        self.network.clone()
    }
}

fn parsed(addrs: &[&str]) -> Vec<std::net::SocketAddr> {
    let at = |addr: &&str| addr.parse().unwrap_or_else(|e| panic!("{addr}: {e}"));
    addrs.iter().map(at).collect()
}
