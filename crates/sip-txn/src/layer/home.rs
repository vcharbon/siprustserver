//! The local addresses a layer serves, each a home: the endpoints it receives
//! on, each datagram tagged with the home it arrived on, and the endpoint a
//! send leaves from (ADR-0079).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::Poll;

use sip_message::Transport;
use sip_net::{UdpEndpoint, UdpPacket};

use super::stream_gate::Intake;

/// A local address the layer serves, by its place among the [`Home`]s the
/// layer was spawned on: [`HomeId::FIRST`] is the first, and the one home of
/// a layer spawned on one endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HomeId(u8);

impl HomeId {
    /// The first home: every send that names none leaves from it.
    pub const FIRST: HomeId = HomeId(0);

    /// The home at `index` among the [`Home`]s the layer was spawned on.
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    /// Its place among the [`Home`]s the layer was spawned on.
    pub const fn index(self) -> u8 {
        self.0
    }
}

/// Why a send naming a home was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeSendError {
    /// The owner task is no longer running
    /// ([`TransactionLayerClosed`](crate::TransactionLayerClosed)).
    Closed,
    /// The layer was not spawned on this home: nothing was sent and no
    /// transaction opened.
    Unserved(HomeId),
}

impl From<crate::TransactionLayerClosed> for HomeSendError {
    fn from(_: crate::TransactionLayerClosed) -> Self {
        Self::Closed
    }
}

impl std::fmt::Display for HomeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => crate::TransactionLayerClosed.fmt(f),
            Self::Unserved(home) => write!(f, "the layer serves no home {}", home.index()),
        }
    }
}

impl std::error::Error for HomeSendError {}

/// Why a layer was not spawned over the homes it was given
/// ([`TransactionLayer::spawn_homed`](crate::TransactionLayer::spawn_homed)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// No home: the layer would have nowhere to receive or send from.
    NoHome,
    /// More homes than a [`HomeId`] names (256): the count given.
    TooManyHomes(usize),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHome => write!(f, "a transaction layer needs a home"),
            Self::TooManyHomes(count) => {
                write!(f, "a transaction layer serves at most 256 homes, not {count}")
            }
        }
    }
}

impl std::error::Error for SpawnError {}

/// Where a received datagram came from, and the home it arrived on.
pub(super) type Arrival = (std::net::SocketAddr, HomeId);

/// One local address a layer is spawned on
/// ([`TransactionLayer::spawn_homed`](crate::TransactionLayer::spawn_homed)).
pub struct Home {
    /// The endpoint bound to the address.
    pub endpoint: Box<dyn UdpEndpoint>,
    /// The `hostport` the home is advertised as, which names it as the
    /// warn-agent of the 400 answering a request refused there (RFC 3261
    /// §20.43). `None` names it by the address the 400 leaves from.
    pub advertised: Option<String>,
    /// The transport its peers use, where the endpoint is the link of a front proxy that
    /// holds their connections and names them: peers over TLS are authenticated there as
    /// they are here. `None`: the endpoint's own.
    pub peers_over: Option<Transport>,
    /// The realm of the homes a peer may use one for another; `None`: it is alone.
    pub realm: Option<String>,
}

/// One home as the owner holds it.
pub(super) struct Served {
    home: HomeId,
    endpoint: Arc<dyn UdpEndpoint>,
    advertised: Option<String>,
    peers_over: Transport,
    realm: Option<String>,
    /// Whether its messages come on connections.
    over_streams: bool,
    /// Whether leaving them unread slows the peers that send them, and nobody else:
    /// where the connections are its own, never on the link of a front proxy, which
    /// carries the messages of every peer.
    paused_when_full: bool,
}

impl Served {
    fn new(home: HomeId, Home { endpoint, advertised, peers_over, realm }: Home) -> Self {
        let over_streams = endpoint.transport().is_reliable();
        let paused_when_full = endpoint.stream_counters().is_some();
        let peers_over = peers_over.unwrap_or_else(|| endpoint.transport());
        let endpoint = Arc::from(endpoint);
        Self { home, endpoint, advertised, peers_over, realm, over_streams, paused_when_full }
    }

    /// The next message of this home, one of a connection of its own only while
    /// `intake` has room for it. Cancellation-safe.
    async fn next(&self, intake: Intake<'_>) -> Option<UdpPacket> {
        if self.paused_when_full {
            intake.has_room().await;
        }
        self.endpoint.recv().await
    }

    pub(super) fn is_over_streams(&self) -> bool {
        self.over_streams
    }

    /// The transport its peers use.
    pub(super) fn transport(&self) -> Transport {
        self.peers_over
    }

    /// Whether its peers are authenticated.
    pub(super) fn is_secured(&self) -> bool {
        self.transport() == Transport::Tls
    }

    /// The endpoint every datagram of this home leaves from.
    pub(super) fn endpoint(&self) -> &dyn UdpEndpoint {
        self.endpoint.as_ref()
    }

    /// The `hostport` that names this home in a datagram toward `toward`:
    /// its advertised one, else the address the datagram leaves from.
    pub(super) fn agent(&self, toward: std::net::SocketAddr) -> String {
        match &self.advertised {
            Some(advertised) => advertised.clone(),
            None => self.endpoint.egress_local_addr(toward).to_string(),
        }
    }
}

/// The homes of a layer, in the order it was spawned on them, at most 256:
/// a home past the 256th is not served. Receiving takes the next datagram of
/// any home, the homes taken in turn so none starves another.
pub(super) struct Homes {
    served: Vec<Served>,
    first_polled: usize,
}

/// The future of one home's next datagram.
type NextDatagram<'a> = Pin<Box<dyn Future<Output = Option<UdpPacket>> + Send + 'a>>;

impl Homes {
    /// The one home `home`, the first.
    pub(super) fn one(home: Home) -> Self {
        Self { served: vec![Served::new(HomeId::FIRST, home)], first_polled: 0 }
    }

    /// The homes of `homes`, in order; refused when there are none or more
    /// than a [`HomeId`] names.
    pub(super) fn new(homes: Vec<Home>) -> Result<Self, SpawnError> {
        if homes.is_empty() {
            return Err(SpawnError::NoHome);
        }
        if homes.len() > usize::from(u8::MAX) + 1 {
            return Err(SpawnError::TooManyHomes(homes.len()));
        }
        let served = homes
            .into_iter()
            .zip(0..=u8::MAX)
            .map(|(home, index)| Served::new(HomeId(index), home))
            .collect();
        Ok(Self { served, first_polled: 0 })
    }

    /// The home `home` names; `None` for one the layer was not spawned on.
    pub(super) fn get(&self, home: HomeId) -> Option<&Served> {
        self.served.get(usize::from(home.0))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Served> {
        self.served.iter()
    }

    /// Whether `one` and `other` are one home, or two of one realm.
    pub(super) fn are_of_one_realm(&self, one: HomeId, other: HomeId) -> bool {
        let realm = |home| self.get(home).and_then(|served| served.realm.as_ref());
        one == other || realm(one).is_some_and(|realm_of_one| Some(realm_of_one) == realm(other))
    }

    /// How many homes the layer serves.
    pub(super) fn count(&self) -> usize {
        self.served.len()
    }

    /// Each home's endpoint, held weakly: what reads the inbound queues
    /// without keeping an endpoint open.
    pub(super) fn inbound(&self) -> Vec<Weak<dyn UdpEndpoint>> {
        self.served.iter().map(|s| Arc::downgrade(&s.endpoint)).collect()
    }

    /// The next datagram, with the home it arrived on; `None` once a home's
    /// endpoint is closed, or when there is no home. One home is read as
    /// its endpoint alone. A message on a connection of its own is taken only while
    /// `intake` has room for it.
    pub(super) async fn recv(&mut self, intake: Intake<'_>) -> Option<(UdpPacket, HomeId)> {
        match self.served.as_slice() {
            [] => None,
            [only] => only.next(intake).await.map(|packet| (packet, HomeId::FIRST)),
            _ => self.recv_any(intake).await,
        }
    }

    /// The next datagram of any home, each poll starting at the home after
    /// the one the previous call started at.
    async fn recv_any(&mut self, intake: Intake<'_>) -> Option<(UdpPacket, HomeId)> {
        let count = self.served.len();
        let start = self.first_polled.checked_rem(count).unwrap_or_default();
        self.first_polled = start + 1;
        let mut next: Vec<(HomeId, NextDatagram<'_>)> = self
            .served
            .iter()
            .cycle()
            .skip(start)
            .take(count)
            .map(|s| -> (HomeId, NextDatagram<'_>) { (s.home, Box::pin(s.next(intake))) })
            .collect();
        std::future::poll_fn(|cx| {
            for (home, datagram) in &mut next {
                if let Poll::Ready(packet) = datagram.as_mut().poll(cx) {
                    return Poll::Ready(packet.map(|p| (p, *home)));
                }
            }
            Poll::Pending
        })
        .await
    }
}
