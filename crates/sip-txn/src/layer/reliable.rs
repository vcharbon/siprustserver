//! What a home whose messages come on connections changes for a transaction
//! (RFC 3261 §17, §18.2.2): no message is sent twice hop by hop (Timers A, E
//! and G), and an answer goes on the connection its request came in on, never on
//! another found by an address, which may be another peer's by then. Every hold
//! keeps its length, Timers D, I, J and K included: D, I and J each also keep a
//! second final off the wire and an ACK its consumer has yet to release, and K
//! absorbs the second final of a request that the node taking its call over sent
//! again.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::header::Via;
use sip_message::received::{
    observed_source, reopened_destination, stamp_received, stamped_destination, Received,
};
use sip_message::{is_written_response, SipMessage, SipRequest, SipResponse};
use sip_net::stream::{PeerName, TrustZone};
use sip_net::types::{Recipient, SendErrorKind};
use sip_net::{PeerAt, SendError, UdpEndpoint};
use sip_retransmit::{Ladder, Schedule};

use super::call_id_budget::Whom;
use super::home::{HomeId, Homes, Served};
use super::key::ServerTxnId;
use super::next_hop::NextHop;
use super::owner::Owner;

/// Which homes receive on connections, by their place.
#[derive(Clone)]
pub(super) struct Reliable(Arc<[bool]>);

impl Reliable {
    /// One home, receiving datagrams.
    #[cfg(test)]
    pub(super) fn datagrams() -> Self {
        Self(Arc::new([false]))
    }

    pub(super) fn of(homes: &Homes) -> Self {
        Self(homes.iter().map(Served::is_over_streams).collect())
    }

    fn is(&self, home: HomeId) -> bool {
        self.serves(home).unwrap_or_default()
    }

    /// Whether `home` receives on connections; `None` when it is not served.
    pub(super) fn serves(&self, home: HomeId) -> Option<bool> {
        self.0.get(usize::from(home.index())).copied()
    }

    /// Where the answers to the request whose top Via is `via`, received from
    /// `src` on `home`, go.
    pub(super) fn answered_at(&self, via: &Via, src: SocketAddr, home: HomeId) -> SocketAddr {
        if self.is(home) {
            src
        } else {
            stamped_destination(via, src)
        }
    }
}

/// The way back to who sent a request on a connection.
#[derive(Debug)]
pub(super) struct Back {
    to: Recipient,
    /// Where a connection is opened to it once there is none (§18.2.2).
    listening: SocketAddr,
    /// Its authenticated peer, if any.
    peer: Option<PeerName>,
}

impl Back {
    /// The way back to `peer` for the request whose top Via is `via`, of which no
    /// connection is known.
    pub(super) fn to_peer(peer: PeerAt, via: &Via) -> Option<Self> {
        let listening = reopened_destination(via).or(peer.last_at)?;
        let name = Some(peer.name.clone());
        Some(Self { to: Recipient::Peer(peer), listening, peer: name })
    }

    pub(super) fn is_of_the_peer_of(&self, other: &Self) -> bool {
        self.peer == other.peer
    }

    pub(super) fn peer(&self) -> Option<&PeerName> {
        self.peer.as_ref()
    }

    pub(super) fn is_of_a_known_peer(&self) -> bool {
        self.peer.is_some()
    }
}

/// Where a message goes.
#[derive(Debug, Clone)]
pub(super) enum Toward {
    Request(NextHop),
    /// An answer, to the address its request came from; over connections `back`
    /// says how, and without it the answer goes where its Via listens.
    Answer {
        address: SocketAddr,
        back: Option<Arc<Back>>,
        /// The trust zone its request came from, if the host tells zones apart.
        zone: Option<TrustZone>,
    },
}

impl From<SocketAddr> for Toward {
    fn from(address: SocketAddr) -> Self {
        Self::Request(address.into())
    }
}

impl From<NextHop> for Toward {
    fn from(hop: NextHop) -> Self {
        Self::Request(hop)
    }
}

impl Toward {
    /// The answer to a request of which nothing is held but its `address`.
    pub(super) fn answer(address: SocketAddr) -> Self {
        Self::Answer { address, back: None, zone: None }
    }

    pub(super) fn address(&self) -> SocketAddr {
        match self {
            Self::Request(hop) => hop.address,
            Self::Answer { address, .. } => *address,
        }
    }

    /// The authenticated peer it is for, if any.
    pub(super) fn peer(&self) -> Option<&PeerName> {
        match self {
            Self::Request(hop) => hop.peer.as_ref().map(|peer| &peer.name),
            Self::Answer { back, .. } => back.as_ref()?.peer(),
        }
    }

    /// Whom its Call-ID is counted with.
    pub(super) fn whom(&self) -> Whom<'_> {
        let zone = match self {
            Self::Request(_) => None,
            Self::Answer { zone, .. } => zone.as_ref(),
        };
        Whom::of(self.peer(), zone)
    }

    pub(super) fn back(&self) -> Option<Arc<Back>> {
        match self {
            Self::Request(_) => None,
            Self::Answer { back, .. } => back.clone(),
        }
    }
}

/// Send the request `buf` over `endpoint` to `hop`: to the peer it names or to
/// nobody.
pub(super) async fn send_request_over(
    endpoint: &dyn UdpEndpoint,
    buf: &[u8],
    hop: &NextHop,
) -> Result<(), SendError> {
    match &hop.peer {
        Some(peer) => endpoint.send_on(buf, hop.address, &Recipient::Peer(peer.clone())).await,
        None => endpoint.send_to(buf, hop.address).await,
    }
}

impl Owner {
    pub(super) fn is_reliable(&self, home: HomeId) -> bool {
        self.reliable.is(home)
    }

    /// The ladder of `schedule` for a message leaving from `home`; `None` where
    /// nothing is sent twice.
    pub(super) fn ladder_on(
        &self,
        home: HomeId,
        schedule: Schedule,
    ) -> Option<(Ladder, std::time::Duration)> {
        if self.is_reliable(home) {
            None
        } else {
            Ladder::armed(schedule)
        }
    }

    /// Where the answers to the request of this turn, whose top Via is `via` and
    /// which came from `src` on `home`, go: over connections, back on its own.
    pub(super) fn back_to_sender(&self, via: &Via, src: SocketAddr, home: HomeId) -> Toward {
        let address = self.reliable.answered_at(via, src, home);
        let connection = self.on_stream.as_ref().and_then(|on| on.connection);
        let back = connection.map(|connection| {
            let (host, port) = observed_source(src);
            let stamped = via.clone().stamped_from(&host, port);
            let listening = reopened_destination(&stamped).unwrap_or(src);
            let peer = self.sender.as_ref().map(|sender| sender.name.clone());
            Arc::new(Back { to: Recipient::Connection(connection), listening, peer })
        });
        Toward::Answer { address, back, zone: self.zone.clone() }
    }

    /// [`back_to_sender`](Self::back_to_sender) for `req`, which its consumer may
    /// have handed back: then on the connection its transaction was opened on.
    pub(super) fn answered_at(&self, req: &SipRequest, src: SocketAddr, home: HomeId) -> Toward {
        match self.back_to_sender(req.top_via(), src, home) {
            Toward::Answer { address, back: None, zone } => {
                let held = ServerTxnId::of_request(req).and_then(|id| self.server_on(id, home));
                let zone = zone.or_else(|| held?.zone.clone());
                Toward::Answer { address, back: held.and_then(|txn| txn.back.clone()), zone }
            }
            back => back,
        }
    }

    /// `req`, received from `src` on `home`, stamped, with where its answers go.
    pub(super) fn received(&self, req: SipRequest, src: SocketAddr, home: HomeId) -> Received {
        let received = stamp_received(req, src);
        if self.is_reliable(home) {
            Received { destination: src, ..received }
        } else {
            received
        }
    }

    /// Where the repeat `buf` leaves for from `home`: an answer where its
    /// transaction answers while one is held, `dest` otherwise and for a
    /// request.
    pub(super) fn repeated_at(&self, buf: &[u8], dest: NextHop, home: HomeId) -> Toward {
        if !self.is_reliable(home) || !is_written_response(buf) {
            return Toward::Request(dest);
        }
        let held = self.answer_of(buf).and_then(|answer| {
            ServerTxnId::of_response(&answer).and_then(|id| self.server_on(id, home)?.toward())
        });
        held.unwrap_or(Toward::answer(dest.address))
    }

    /// Send `buf` over `served`, whose messages go on connections. An answer goes
    /// on the one its request came in on or, once closed, to the same peer; one
    /// whose request no transaction holds any more, to where its Via listens, and
    /// nowhere where peers are authenticated, as a Via proves nobody. A
    /// request goes to the peer it names, else on any connection to its address.
    pub(super) async fn send_on_connection(
        &self,
        served: &Served,
        buf: &[u8],
        dest: &Toward,
    ) -> Result<(), SendError> {
        let endpoint = served.endpoint();
        match dest {
            Toward::Answer { back: Some(back), .. } => {
                endpoint.send_on(buf, back.listening, &back.to).await
            }
            Toward::Answer { back: None, .. } if served.is_secured() => {
                let message = "no transaction says which peer the answer is for".to_string();
                Err(SendError { message, kind: SendErrorKind::NotConnected })
            }
            Toward::Answer { address, back: None, .. } => {
                let answer = self.answer_of(buf);
                let listening = answer.and_then(|a| reopened_destination(a.top_via()));
                endpoint.send_to(buf, listening.unwrap_or(*address)).await
            }
            Toward::Request(hop) => {
                debug_assert!(!is_written_response(buf), "an answer sent by address alone");
                send_request_over(endpoint, buf, hop).await
            }
        }
    }

    fn answer_of(&self, buf: &[u8]) -> Option<SipResponse> {
        match self.parser.parse(buf) {
            Ok(SipMessage::Response(answer)) => Some(answer),
            _ => None,
        }
    }
}
