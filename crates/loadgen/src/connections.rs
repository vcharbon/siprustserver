//! The parties' SIP over TCP or TLS: each endpoint of the mux keeps one connection open
//! to each address of the system under test, whatever there is to send, and opens it
//! again as it ends.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_net::stream::{Securing, StreamLimits};
use sip_net::{
    BindError, BindErrorReason, BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint,
    UndeliveredPacket,
};

mod log;
mod plain;
mod tls;

pub use log::{ConnectionEnd, ConnectionEvent, ConnectionLog, Happened, PartyConnections};
pub use plain::ByAddress;
pub use tls::{Outside, Party, TlsParties};

/// The wait before a connection that ended is opened again: a peer that reconnects at once.
const AT_ONCE: Duration = Duration::from_millis(1);

/// What secures the endpoint bound at an address: what names the addresses it connects to.
pub type SecuringOf = Arc<dyn Fn(SocketAddr) -> Result<Arc<dyn Securing>, String> + Send + Sync>;

/// `fabric` with every endpoint bound over connections.
pub struct OverConnections {
    fabric: Arc<dyn SignalingNetwork>,
    securing: SecuringOf,
    log: Arc<ConnectionLog>,
}

impl OverConnections {
    /// Connections of `fabric`, each endpoint's named and secured by `securing`, their
    /// openings and ends written down as `clock` tells them.
    pub fn new(fabric: Arc<dyn SignalingNetwork>, securing: SecuringOf, clock: Clock) -> Self {
        Self { fabric, securing, log: Arc::new(ConnectionLog::new(clock)) }
    }

    pub fn log(&self) -> Arc<ConnectionLog> {
        self.log.clone()
    }
}

#[async_trait]
impl SignalingNetwork for OverConnections {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let addr = opts.addr;
        let refused = |message| BindError { reason: BindErrorReason::OsError, addr, message };
        let securing = (self.securing)(addr).map_err(refused)?;
        let securing = Arc::new(log::Noting::new(securing, self.log.clone(), addr));
        let limits = StreamLimits {
            reopened_within: AT_ONCE,
            max_queued: opts.queue_max,
            ..StreamLimits::DEFAULT
        };
        let opts = BindStreamOpts::new(opts).with_limits(limits).secured_by(securing);
        self.fabric.bind_stream(opts).await
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.fabric.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.fabric.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.fabric.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.fabric.bump_in_flight(delta);
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.fabric.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.fabric.await_in_flight(timeout).await;
    }
}
