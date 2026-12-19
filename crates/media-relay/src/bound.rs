//! A bound relay port: its endpoint, the generation of its bind, and the task
//! that hands each datagram it receives to the relay task.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint, UdpPacket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// A datagram received on local port `port`, by the bind of `generation`, at
/// the `tokio::time` instant `read_at` its reader took it from the endpoint.
pub(crate) struct Arrival {
    pub(crate) port: u16,
    pub(crate) generation: u64,
    pub(crate) read_at: Instant,
    pub(crate) packet: UdpPacket,
}

/// A port the relay task holds bound. Dropping it stops its reader; the
/// endpoint is unbound once the aborted reader is gone.
pub(crate) struct BoundPort {
    pub(crate) endpoint: Arc<dyn UdpEndpoint>,
    pub(crate) generation: u64,
    reader: JoinHandle<()>,
}

impl BoundPort {
    /// Bind `addr` and start handing what it receives to `arrivals`, each
    /// datagram stamped with `generation` and the instant it was read.
    ///
    /// A datagram the reader took and has not handed over when the port is
    /// unbound is lost with the bind, and no counter sees it: the relay task
    /// would have counted it a stale arrival, of a bind that is gone.
    pub(crate) async fn bind(
        net: &dyn SignalingNetwork,
        addr: SocketAddr,
        queue_max: usize,
        generation: u64,
        arrivals: mpsc::Sender<Arrival>,
    ) -> Result<Self, BindError> {
        let endpoint: Arc<dyn UdpEndpoint> =
            Arc::from(net.bind_udp(BindUdpOpts::new(addr, queue_max)).await?);
        let port = addr.port();
        let reading = endpoint.clone();
        let reader = tokio::spawn(async move {
            while let Some(packet) = reading.recv().await {
                let arrival = Arrival { port, generation, read_at: Instant::now(), packet };
                if arrivals.send(arrival).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self { endpoint, generation, reader })
    }

    /// Stop reading and unbind: when this returns, the endpoint is dropped
    /// and its address is free on the network.
    pub(crate) async fn unbind(mut self) {
        self.reader.abort();
        let _ = (&mut self.reader).await;
    }
}

impl Drop for BoundPort {
    fn drop(&mut self) {
        self.reader.abort();
    }
}
