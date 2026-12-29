//! What a core does of its own where its faces carry connections (RFC 3261 §18): the
//! outside face holds those of the peers, the inside one is the link of the workers
//! ([`sip_net::link`]). An answer to a peer goes on the connection its request came in
//! on (§18.2.2), which the Via this proxy pushed on that request names, so nothing is
//! kept of it here. A request to a worker says who sent it, and one of a worker which
//! authenticated peer it is for.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::header::{ParamValue, Via};
use sip_message::received::reopened_destination;
use sip_message::{Method, SipMessage};
use sip_net::stream::{Ends, PeerIdentity, PeerName, TrustZone};
use sip_net::{ConnectionId, OpenAt, Origin, PeerAt, Recipient, SendError, UdpEndpoint, UdpPacket};

use crate::addr::ProxyAddr;
use crate::headers::via_cookie_params;
use crate::observability::metrics::Face;
use crate::strategy::RouteParams;

use super::request::Arrival;
use super::ProxyCore;

/// The parameter of this proxy's Via that names a connection of its outside face.
const CONNECTION: &str = "cn";

/// What the endpoint says of a message that came on a connection.
#[derive(Debug, Default)]
pub(in crate::core) struct OnConnection {
    connection: Option<ConnectionId>,
    peer: Option<Arc<PeerIdentity>>,
    /// The trust zone of its sender, where nobody authenticates it.
    zone: Option<TrustZone>,
    /// The authenticated peer a worker's message is for.
    meant_for: Option<Box<PeerAt>>,
}

impl OnConnection {
    pub(in crate::core) fn of(packet: &UdpPacket) -> Self {
        Self {
            connection: packet.connection,
            peer: packet.peer.clone(),
            zone: packet.zone.clone(),
            meant_for: packet.meant_for.clone(),
        }
    }
}

/// Who a worker is told a message came from.
#[derive(Debug, Clone)]
pub(in crate::core) enum Sender {
    /// Nobody authenticated, on a face whose zones are not told apart; this proxy's own
    /// word over TCP too.
    Unknown,
    Peer(Arc<PeerIdentity>),
    In(TrustZone),
}

impl Sender {
    /// Who sent `msg`, which came as `on` says.
    fn of(on: &OnConnection, msg: &SipMessage) -> Self {
        let zone = || on.zone.clone().map(Self::In);
        let peer = on.peer.as_ref().map(|peer| Self::Peer(as_told(peer, msg)));
        peer.or_else(zone).unwrap_or(Self::Unknown)
    }

    fn origin(&self) -> Origin<'_> {
        match self {
            Self::Unknown => Origin::Nobody,
            Self::Peer(peer) => Origin::Peer(peer),
            Self::In(zone) => Origin::InZone(zone),
        }
    }
}

/// Whom a message is for, or from, beside the address it goes to.
#[derive(Debug, Clone)]
pub(in crate::core) enum Whose {
    /// Whoever is at the address.
    Address,
    /// For a worker, in the name of who sent it, and the other worker that holds the call,
    /// for when that one is lost.
    From(Sender, Option<SocketAddr>),
    /// For a worker, this proxy's own word that its request reached nobody.
    Unreached,
    For(Recipient),
    /// For whoever is on this connection, or else for the authenticated peer it was of.
    Back(ConnectionId, Option<PeerName>),
}

impl Whose {
    /// Sends `bytes` over `endpoint` to `dst`.
    pub(in crate::core) async fn send(
        &self,
        endpoint: &dyn UdpEndpoint,
        bytes: &[u8],
        dst: SocketAddr,
    ) -> Result<(), SendError> {
        match self {
            Self::Address => endpoint.send_to(bytes, dst).await,
            Self::From(sender, other) => {
                endpoint.pass_on(bytes, dst, sender.origin(), *other).await
            }
            Self::Unreached => endpoint.pass_on(bytes, dst, Origin::Unreached, None).await,
            Self::For(recipient) => endpoint.send_on(bytes, dst, recipient).await,
            Self::Back(connection, _) => {
                endpoint.send_on(bytes, dst, &Recipient::Connection(*connection)).await
            }
        }
    }
}

impl ProxyCore {
    /// Whom the request `msg`, forwarded to `target` on `egress`, is for or from; `stated`
    /// is the cookie its Route carried, or the one its CANCEL goes by. One that opens a call
    /// is for one worker alone: another would call a second time.
    pub(in crate::core) fn whose_request(
        &self,
        msg: &SipMessage,
        arrival: Arrival<'_>,
        (egress, target): (Face, &ProxyAddr),
        stated: Option<&RouteParams>,
    ) -> Whose {
        let Some(on) = arrival.on else { return Whose::Address };
        match egress {
            Face::Internal => {
                let stated = stated.filter(|_| !opens_a_call(msg));
                let other = stated.and_then(|stated| self.other_owner(msg, stated, target));
                Whose::From(Sender::of(on, msg), other)
            }
            Face::External => match &on.meant_for {
                Some(peer) => Whose::For(Recipient::Peer((**peer).clone())),
                None => Whose::Address,
            },
        }
    }

    /// The listener a message to `peer` at `to`, unknown where a name leads there, leaves by,
    /// and the address it goes to: that of the outside face, or of another core of this
    /// proxy at one of the addresses `peer` may be connected to. Several boxes may prove its
    /// name, and one alone knows the call: a listener the box at `to` is connected to comes
    /// first, then one the box last heard is, and only then one any of them is. The addresses
    /// of one realm prove names alike: a name proven at one is believed at the others.
    pub(in crate::core) fn listener_for(
        &self,
        peer: &PeerAt,
        to: Option<SocketAddr>,
    ) -> (&Arc<dyn UdpEndpoint>, Option<SocketAddr>) {
        let own = self.endpoint_of(Face::External);
        let beside = self.beside.iter().filter(|(at, _)| peer.or_on.contains(at));
        let listeners: Vec<_> = std::iter::once(own).chain(beside.map(|(_, it)| it)).collect();
        let last = peer.last_at.filter(|last| to.is_none_or(|to| to.ip() == last.ip()));
        let sought = [
            to.map(OpenAt::Exactly),
            last.map(OpenAt::Exactly),
            to.map(|to| OpenAt::From(to.ip())),
            peer.last_at.map(OpenAt::Exactly),
            peer.last_at.map(|last| OpenAt::From(last.ip())),
            Some(OpenAt::Anywhere),
        ];
        let open = |at| listeners.iter().find(|it| it.is_open_to(&peer.name, at)).copied();
        let listener = sought.into_iter().flatten().find_map(open).unwrap_or(own);
        let is_there = |last: &SocketAddr| listener.is_open_to(&peer.name, OpenAt::Exactly(*last));
        let to = to.or_else(|| peer.last_at.filter(is_there));
        (listener, to.or_else(|| listener.address_of(&peer.name)))
    }

    /// Where the worker is that holds the call of `msg` beside the one at `target`, by
    /// `stated`, the cookie of a Route or a Via of this proxy, once it verifies.
    fn other_owner(
        &self,
        msg: &SipMessage,
        stated: &RouteParams,
        target: &ProxyAddr,
    ) -> Option<SocketAddr> {
        let cookie = self.strategy.verified_cookie(stated, msg)?;
        let its = self.registry.lookup_by_address(target)?.id;
        let primary = self.strategy.stickiness_primary(&cookie)?;
        let backup = self.strategy.stickiness_backup(&cookie)?;
        let other = match (its == primary, its == backup) {
            (true, false) => backup,
            (false, true) => primary,
            _ => return None,
        };
        self.registry.resolve(other)?.address.to_socket_addr()
    }

    /// Whom the response `msg`, relayed to `target` on `egress`, is for or from, and where it goes
    /// once the connection its request came in on is closed: `ours` is the Via this
    /// proxy pushed on that request and `next` the one of the hop that sent it. A
    /// connection is named by a worker's answer alone: a peer may write any there.
    pub(in crate::core) fn whose_response(
        &self,
        msg: &SipMessage,
        arrival: Arrival<'_>,
        (ours, next): (&Via, &Via),
        (egress, target): (Face, &ProxyAddr),
    ) -> (Whose, Option<SocketAddr>) {
        let Some(on) = arrival.on else { return (Whose::Address, None) };
        if egress == Face::Internal {
            let other = self.other_owner(msg, &via_cookie_params(ours), target);
            return (Whose::From(Sender::of(on, msg), other), None);
        }
        if arrival.face == Face::External {
            return (Whose::Address, None);
        }
        let peer = on.meant_for.as_deref();
        let connection = self.connection_named_by(ours).and_then(|number| {
            let name = peer.map(|peer| &peer.name);
            self.endpoint_of(egress).connection_of(number, name)
        });
        let is_open = |connection| {
            let own = self.endpoint_of(egress);
            peer.is_none_or(|peer| own.is_open_to(&peer.name, OpenAt::On(connection)))
        };
        let whose = match (connection.filter(|it| is_open(*it)), peer) {
            (Some(connection), peer) => Whose::Back(connection, peer.map(|peer| peer.name.clone())),
            (None, Some(peer)) => Whose::For(Recipient::Peer(peer.clone())),
            (None, None) => Whose::Address,
        };
        (whose, reopened_destination(next))
    }

    /// Whom the own final of this proxy to a request that came as `arrival` says is for
    /// or from, and where it goes once the connection of that request is closed.
    pub(in crate::core) fn whose_own_final(
        &self,
        arrival: Arrival<'_>,
        stamped: &Via,
    ) -> (Whose, Option<SocketAddr>) {
        let Some(on) = arrival.on else { return (Whose::Address, None) };
        match (arrival.face, on.connection) {
            (Face::External, Some(connection)) => {
                (Whose::For(Recipient::Connection(connection)), reopened_destination(stamped))
            }
            (Face::External, None) => (Whose::Address, None),
            (Face::Internal, _) => {
                let in_its_place = |peer: &PeerAt| Sender::Peer(self.standing_for(peer));
                let sender = on.meant_for.as_deref().map_or(Sender::Unknown, in_its_place);
                (Whose::From(sender, None), Some(arrival.src))
            }
        }
    }

    /// `via`, which this proxy pushes on the request that came as `arrival` says,
    /// naming the connection its answer goes on.
    pub(in crate::core) fn via_naming_connection(&self, via: Via, arrival: Arrival<'_>) -> Via {
        let connection = arrival.on.and_then(|on| on.connection);
        match connection.filter(|_| arrival.face == Face::External) {
            Some(connection) => {
                let named = format!("{:x}-{:x}", self.run, connection.number());
                via.with_param(CONNECTION, ParamValue::text(named.as_str()))
            }
            None => via,
        }
    }

    /// The number of the connection `ours`, a Via of this proxy, names; `None` for one
    /// it numbered before it last started.
    fn connection_named_by(&self, ours: &Via) -> Option<u64> {
        let (run, number) = ours.param(CONNECTION)?.as_str()?.split_once('-')?;
        let read = |text| u64::from_str_radix(text, 16).ok();
        (read(run)? == self.run).then(|| read(number))?
    }

    /// The peer `peer` names, for what this proxy answers a worker in its place: it was
    /// heard nowhere else than the worker says.
    fn standing_for(&self, PeerAt { name, last_at, .. }: &PeerAt) -> Arc<PeerIdentity> {
        let outside = self.endpoint_of(Face::External).local_addr();
        Arc::new(PeerIdentity::told(
            name.clone(),
            Ends { local: outside, peer: last_at.unwrap_or(outside) },
        ))
    }
}

/// `peer` as a worker is told of it with `msg`: the certificate goes with the INVITE
/// that may open a call, and only the name with the rest.
fn as_told(peer: &Arc<PeerIdentity>, msg: &SipMessage) -> Arc<PeerIdentity> {
    if opens_a_call(msg) || peer.certificate.is_none() {
        return peer.clone();
    }
    Arc::new(PeerIdentity { certificate: None, ..(**peer).clone() })
}

fn opens_a_call(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(req) => *req.method() == Method::Invite && req.to().tag().is_none(),
        SipMessage::Response(_) => false,
    }
}

#[cfg(test)]
#[path = "connections_tests.rs"]
pub(in crate::core) mod tests;
