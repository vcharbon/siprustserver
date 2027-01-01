//! The parties whose SIP goes over TCP or TLS: each keeps one connection open to each
//! address of the system under test, whatever there is to send, and opens it again as it
//! ends. The system connects to a party that listens, and is refused by one that does not:
//! that party places and receives its calls on the connections it opened.

use std::collections::{BTreeSet, HashSet};
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use sip_clock::Clock;
use sip_net::stream::{DoorLimits, Insecure, Rate, Securing, StreamLimits};
use sip_net::{
    BindError, BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint, UndeliveredPacket,
};

use crate::MuxCore;

mod log;
mod plain;
mod stated;
mod tls;

pub use log::{
    ConnectionEnd, ConnectionEvent, ConnectionLog, Happened, Loss, NotOpen, PartyConnections,
};
pub use plain::ByAddress;
pub use stated::{Over, PartySpec};
pub use tls::{Outside, Party, TlsParties};

/// The wait before a connection that ended is opened again: a peer that reconnects at once.
const AT_ONCE: Duration = Duration::from_millis(1);

/// The longest wait before it is tried again, however often it failed.
const AT_MOST: Duration = Duration::from_secs(1);

/// More connections than any system under test opens.
const ANY: usize = 1_000_000;

/// Faster than any system under test opens them: one a call, at the rates of a load run.
const AT_ANY_RATE: Rate = Rate { per_second: 100_000, burst: 100_000 };

/// More handshakes at once than such a system has.
const SECURING: usize = 65_536;

/// Longer than a run: a system may open a connection and leave it silent.
const NEVER: Duration = Duration::from_secs(30 * 24 * 3_600);

/// What a party of a test bears of the system: everything the host has room for. A
/// connection it still turns away is a limit of this side ([`MuxCore::turned_away`]).
const LIMITS: StreamLimits = StreamLimits {
    reopened_within: AT_ONCE,
    reopened_at_most: AT_MOST,
    redialled_within: AT_MOST,
    max_securing: SECURING,
    max_securing_unknown: SECURING,
    first_message_within: NEVER,
    idle_within: NEVER,
    door: DoorLimits {
        max_connections: ANY,
        max_per_address: ANY,
        new_per_address: AT_ANY_RATE,
        max_per_peer: ANY,
        new_per_peer: AT_ANY_RATE,
    },
    ..StreamLimits::DEFAULT
};

/// Why a connection the system opened is not secured that are limits or faults of this side,
/// counted with those it turns away.
pub(crate) const OWN_LIMITS: [Insecure; 2] = [Insecure::Crowded, Insecure::Fault];

/// How long the parties have to be connected before the first call of a run.
const CONNECTED_WITHIN: Duration = Duration::from_secs(30);

/// How long the system under test has to take up a connection the party counts open: over
/// TLS 1.3 the party's side of the handshake ends first, and a call to it is refused until
/// the other's does.
const TAKEN_UP_WITHIN: Duration = Duration::from_secs(1);

/// How often each party asks each address if it is there: a system may close a plain
/// connection that carried no message, this stack's own after 32 s ([`StreamLimits`]).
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

/// A bound party that does not listen, or not connected to each address it keeps a
/// connection to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stood {
    pub party: SocketAddr,
    pub listens: bool,
    pub not_connected_to: Vec<SocketAddr>,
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

    /// Each party with each address it keeps a connection to.
    fn kept(&self) -> Vec<(SocketAddr, SocketAddr)> {
        let kept = |party: &ConnectedParty| {
            let at = party.at;
            party.kept().into_iter().map(move |to| (at, to))
        };
        self.parties.iter().flat_map(kept).collect()
    }

    /// The connections the bound parties keep that are not open now.
    pub fn not_open(&self) -> Vec<NotOpen> {
        self.log.not_open(&self.kept(), Duration::ZERO)
    }

    /// How those of the parties at `bound` stand now that do not listen or are not connected.
    pub fn stood(&self, bound: &BTreeSet<SocketAddr>) -> Vec<Stood> {
        let not_open = self.not_open();
        let of = |party: &ConnectedParty| {
            let down = not_open.iter().filter(|one| one.party == party.at).map(|one| one.to);
            Stood { party: party.at, listens: party.listens, not_connected_to: down.collect() }
        };
        let stood = self.parties.iter().filter(|party| bound.contains(&party.at)).map(of);
        stood.filter(|one| !one.listens || !one.not_connected_to.is_empty()).collect()
    }

    /// Those of the bound parties' that are not open, or not for as long as the system has to
    /// take them up.
    pub fn not_taken_up(&self) -> Vec<NotOpen> {
        self.log.not_open(&self.kept(), TAKEN_UP_WITHIN)
    }

    /// Resolves once every connection the bound parties keep is open and taken up. An error
    /// states each one that is not, and why.
    pub async fn opened(&self) -> std::io::Result<()> {
        let kept = self.kept();
        let taken_up = self.log.taken_up(&kept, TAKEN_UP_WITHIN);
        tokio::time::timeout(CONNECTED_WITHIN, taken_up).await.map_err(|_| {
            let missing = self.log.not_open(&kept, TAKEN_UP_WITHIN);
            let (count, open) = (kept.len(), kept.len().saturating_sub(missing.len()));
            let why =
                missing.iter().map(|one| format!("; {} to {}: {}", one.party, one.to, one.why));
            let why = format!("{open} of {count} connections opened{}", why.collect::<String>());
            Error::new(ErrorKind::TimedOut, why)
        })
    }

    /// [`opened`](Self::opened), the parties being endpoints of `core`: each connection is
    /// supervised from then on.
    pub async fn connected(&self, core: &MuxCore) -> std::io::Result<()> {
        self.opened().await?;
        let log = self.log.clone();
        core.at_sides(Arc::new(move |party, from| log.side_of(party, from)));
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
        let limits = StreamLimits { max_queued: opts.queue_max, ..LIMITS };
        let opts = BindStreamOpts::new(opts).with_limits(limits).secured_by(securing);
        let endpoint = self.fabric.bind_stream(opts).await?;
        let (log, at) = (self.log.clone(), party.at);
        endpoint.install_unreached_tap(Arc::new(move |unsent| {
            log.never_left((at, unsent.to), &unsent.message)
        }));
        Ok(endpoint)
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
