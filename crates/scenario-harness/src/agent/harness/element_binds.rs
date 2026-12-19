//! The elements of a run's media plane that do not touch RTP: each binds
//! its ports through a [`MediaElement`]'s network, which names every port
//! for the media rules, and states which two of its ports forward to each
//! other, which the media rules check every packet out against.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use layer_harness::Recorder;
use rtp_rules::Elements;
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint, UndeliveredPacket};

/// Every element's ports, each with its element's name, and the pairs
/// stated so far, each from its instant on the run's clock.
#[derive(Debug, Default)]
pub(in crate::agent) struct ElementPorts {
    names: BTreeMap<SocketAddr, String>,
    pairs: Vec<(SocketAddr, SocketAddr, u64)>,
}

impl ElementPorts {
    /// The elements as the media rules read them.
    pub(in crate::agent) fn elements(&self) -> Elements {
        let ports = self.names.keys().fold(Elements::none(), |e, port| e.with_port(*port));
        self.pairs.iter().fold(ports, |e, (a, b, from_ms)| e.with_pair(*a, *b, *from_ms))
    }

    /// The name of the element each port belongs to.
    pub(in crate::agent) fn names(&self) -> &BTreeMap<SocketAddr, String> {
        &self.names
    }
}

/// The run's element ports, shared with each [`MediaElement`].
pub(in crate::agent) type SharedElementPorts = Arc<Mutex<ElementPorts>>;

/// One element of a run's media plane (a relay): the network it binds its
/// ports through, and the pairs of ports it forwards between. A copy out
/// of one port of a pair must equal a packet that reached the other
/// (ADR-0082 §7); a copy out of a port no pair names fails the run.
#[derive(Clone)]
pub struct MediaElement {
    name: String,
    ports: SharedElementPorts,
    inner: Arc<dyn SignalingNetwork>,
    recorder: Recorder,
}

impl MediaElement {
    pub(in crate::agent) fn new(
        name: String,
        ports: SharedElementPorts,
        inner: Arc<dyn SignalingNetwork>,
        recorder: Recorder,
    ) -> Self {
        Self { name, ports, inner, recorder }
    }

    /// The network the element binds its ports through: each bind made on
    /// it is a port of this element, and a finding on a copy out of it that
    /// its packet in did not raise is charged to the element's name, a
    /// system under test (`WaiverScope::on_party` names it).
    pub fn network(&self) -> Arc<dyn SignalingNetwork> {
        Arc::new(ElementBinds { element: self.clone() })
    }

    /// `a` and `b` forward to each other from now on, in place of any pair
    /// either was in before, which ends for its other port too.
    pub fn pair(&self, a: SocketAddr, b: SocketAddr) {
        let now = u64::try_from(self.recorder.clock().now_ms()).unwrap_or_default();
        self.lock().pairs.push((a, b, now));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ElementPorts> {
        self.ports.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// An element's network: its binds noted as the element's ports.
struct ElementBinds {
    element: MediaElement,
}

#[async_trait]
impl SignalingNetwork for ElementBinds {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let endpoint = self.element.inner.bind_udp(opts).await?;
        let name = self.element.name.clone();
        self.element.lock().names.insert(endpoint.local_addr(), name);
        Ok(endpoint)
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.element.inner.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.element.inner.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.element.inner.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.element.inner.bump_in_flight(delta)
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.element.inner.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.element.inner.await_in_flight(timeout).await
    }
}
