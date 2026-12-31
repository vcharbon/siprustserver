//! The parties whose SIP goes over TCP or TLS: each keeps one connection open to each
//! address of the system under test, whatever there is to send, and opens it again as it
//! ends. The system connects to a party that listens, and is refused by one that does not:
//! that party places and receives its calls on the connections it opened.

use std::collections::HashSet;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_net::stream::{Securing, StreamLimits};
use sip_net::{
    BindError, BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint, UndeliveredPacket,
};

use crate::MuxCore;

mod log;
mod plain;
mod stated;
mod tls;

pub use log::{ConnectionEnd, ConnectionEvent, ConnectionLog, Happened, Loss, PartyConnections};
pub use plain::ByAddress;
pub use stated::{Over, PartySpec};
pub use tls::{Outside, Party, TlsParties};

/// The wait before a connection that ended is opened again: a peer that reconnects at once.
const AT_ONCE: Duration = Duration::from_millis(1);

/// How long the parties have to be connected before the first call.
const CONNECTED_WITHIN: Duration = Duration::from_secs(30);

/// How long the system under test has to take up a connection the party counts open: over
/// TLS 1.3 the party's side of the handshake ends first, and a call to it is refused until
/// the other's does.
const TAKEN_UP_WITHIN: Duration = Duration::from_secs(1);

/// How often each party asks each address if it is there: a plain connection that carried
/// no message is closed after 32 s ([`StreamLimits`]).
const SUPERVISED_EVERY: Duration = Duration::from_secs(20);

/// A party whose SIP goes over connections.
#[derive(Clone)]
pub struct ConnectedParty {
    /// The address its endpoint is asked for at.
    pub at: SocketAddr,
    /// What names and secures its connections, and states those it keeps
    /// ([`Securing::kept`]).
    pub securing: Arc<dyn Securing>,
    /// Whether the system may connect to it. The socket of one that does not listen takes
    /// the system's connection and closes it with nothing read.
    pub listens: bool,
}

impl ConnectedParty {
    /// The addresses it keeps a connection to, the first place of each peer it keeps.
    fn kept(&self) -> Vec<SocketAddr> {
        let Some(kept) = self.securing.kept() else { return Vec::new() };
        let kept = kept.borrow().clone();
        kept.iter().filter_map(|peer| self.securing.places(peer).into_iter().next()).collect()
    }
}

/// `fabric` with the endpoint of each connected party bound over connections, and every
/// other address, a party's on UDP or one of media, over UDP.
pub struct OverConnections {
    fabric: Arc<dyn SignalingNetwork>,
    parties: Vec<ConnectedParty>,
    log: Arc<ConnectionLog>,
}

impl OverConnections {
    /// `parties` on connections of `fabric`, what becomes of each connection written down as
    /// `clock` tells it. Two parties at one address are refused: they are one endpoint.
    pub fn new(
        fabric: Arc<dyn SignalingNetwork>,
        parties: Vec<ConnectedParty>,
        clock: Clock,
    ) -> Result<Self, String> {
        let mut places = HashSet::new();
        if let Some(party) = parties.iter().find(|party| !places.insert(party.at)) {
            return Err(format!("two parties on connections are at {}", party.at));
        }
        Ok(Self { fabric, parties, log: Arc::new(ConnectionLog::new(clock)) })
    }

    pub fn log(&self) -> Arc<ConnectionLog> {
        self.log.clone()
    }

    /// Resolves once every connection the bound parties keep is open and taken up. An error
    /// states each one that is not, and why.
    pub async fn opened(&self) -> std::io::Result<()> {
        let kept = |party: &ConnectedParty| {
            let at = party.at;
            party.kept().into_iter().map(move |to| (at, to))
        };
        let kept: Vec<_> = self.parties.iter().flat_map(kept).collect();
        let count = kept.len();
        let taken_up = async {
            loop {
                self.log.opened(count).await;
                let refused = tokio::time::timeout(TAKEN_UP_WITHIN, self.log.short_of(count));
                if refused.await.is_err() {
                    return;
                }
            }
        };
        tokio::time::timeout(CONNECTED_WITHIN, taken_up).await.map_err(|_| {
            let missing = |(party, to): &(SocketAddr, SocketAddr)| {
                let why = self.log.missing(*party, *to)?;
                Some(format!("; {party} to {to}: {why}"))
            };
            let missing: String = kept.iter().filter_map(missing).collect();
            let why = format!("{} of {count} connections opened{missing}", self.log.open_now());
            Error::new(ErrorKind::TimedOut, why)
        })
    }

    /// [`opened`](Self::opened), the parties being endpoints of `core`: each connection is
    /// supervised from then on.
    pub async fn connected(&self, core: &MuxCore) -> std::io::Result<()> {
        self.opened().await?;
        for party in &self.parties {
            core.supervise(party.at, party.kept(), SUPERVISED_EVERY);
        }
        Ok(())
    }
}

#[async_trait]
impl SignalingNetwork for OverConnections {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let Some(party) = self.parties.iter().find(|party| party.at == opts.addr) else {
            return self.fabric.bind_udp(opts).await;
        };
        let securing = Arc::new(log::Noting::new(party.clone(), self.log.clone()));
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
