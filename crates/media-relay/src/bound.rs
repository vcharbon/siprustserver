//! A bound relay port: its endpoint, and the task that serves it.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::hosting::inside;
use crate::port::{serve, Served};
use crate::room;

/// The receive buffer asked for a port's socket: provisional. Linux grants
/// twice, 64 KiB, in bytes as the kernel charges them, not in datagrams: a
/// small packet may cost 2 to 4 KiB on a network card, so 16 to 30 of one
/// audio stream wait, some 0.3 to 0.6 s of G.711, and more on the loopback.
/// It bounds how late an overloaded relay sends a datagram on. A host whose
/// `net.core.rmem_max` is lower grants less, and the
/// relay runs on that without a word.
pub(crate) const RECV_BUFFER_BYTES: usize = 32 * 1024;

/// The fewest bytes the kernel charges a datagram that waits.
const LEAST_CHARGE_BYTES: usize = 512;

/// The most datagrams a port's socket holds.
pub(crate) const SOCKET_HOLDS_MAX: usize = 2 * RECV_BUFFER_BYTES / LEAST_CHARGE_BYTES;

/// A port held bound. Dropping it stops its task; the port is unbound once
/// the task and every sender on its endpoint are gone.
pub(crate) struct BoundPort {
    endpoint: Arc<dyn UdpEndpoint>,
    serving: Option<Serving>,
}

struct Serving {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// The datagrams an unbound port received and decided of none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Lost {
    /// Those that waited at it at the unbind.
    pub(crate) unread: u64,
    /// Those that found no room.
    pub(crate) overflowed: u64,
}

impl BoundPort {
    /// Bind `addr`, its socket on `runtime`, where it is to be
    /// [served](Self::serve); what it receives waits at it until then.
    pub(crate) async fn bind(
        net: &dyn SignalingNetwork,
        runtime: &Handle,
        addr: SocketAddr,
    ) -> Result<Self, BindError> {
        let opts = BindUdpOpts::new(addr, room::DATAGRAMS_MAX)
            .with_pre_ingress(room::bounded_in_bytes())
            .with_recv_buffer(RECV_BUFFER_BYTES);
        let endpoint = Arc::from(inside(runtime, net.bind_udp(opts)).await?);
        Ok(Self { endpoint, serving: None })
    }

    /// The endpoint its session's owner sends on.
    pub(crate) fn endpoint(&self) -> Arc<dyn UdpEndpoint> {
        self.endpoint.clone()
    }

    /// Start the task of `port` on `runtime`, its owner's.
    pub(crate) fn serve(&mut self, runtime: &Handle, port: Served) {
        let (stop, stopped) = oneshot::channel();
        let task = runtime.spawn(serve(port, stopped));
        self.serving = Some(Serving { stop, task });
    }

    /// The datagrams that found no room at the port, its socket's included.
    pub(crate) fn overflowed(&self) -> u64 {
        let counters = self.endpoint.counters();
        counters
            .tail_dropped
            .saturating_add(counters.pre_ingress_dropped)
            .saturating_add(counters.kernel_rx_dropped)
    }

    /// Stop the tasks of `ports`, each once the datagram it has is sent: when
    /// this returns none holds an endpoint of them.
    pub(crate) async fn stop(ports: &mut [BoundPort]) {
        let serving = ports.iter_mut().filter_map(|port| port.serving.take());
        let stopping = serving.map(|Serving { stop, task }| {
            let _ = stop.send(());
            task
        });
        for task in stopping.collect::<Vec<_>>() {
            let _ = task.await;
        }
    }

    /// Stop receiving, then count and unbind a port [stopped](Self::stop):
    /// when this returns the address is free on the network, once no owner
    /// holds the endpoint.
    pub(crate) async fn unbind(self) -> Lost {
        self.endpoint.close().await;
        let waiting = (0..room::DATAGRAMS_MAX).map_while(|_| self.endpoint.try_recv());
        let unread = u64::try_from(waiting.count()).unwrap_or(u64::MAX);
        Lost { unread, overflowed: self.overflowed() }
    }
}
