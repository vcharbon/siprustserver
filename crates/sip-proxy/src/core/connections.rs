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
use sip_net::stream::{Ends, PeerIdentity};
use sip_net::{ConnectionId, Origin, PeerAt, Recipient, SendError, UdpEndpoint, UdpPacket};

use crate::observability::metrics::Face;

use super::request::Arrival;
use super::ProxyCore;

/// The parameter of this proxy's Via that names a connection of its outside face.
const CONNECTION: &str = "cn";

/// What the endpoint says of a message that came on a connection.
#[derive(Debug, Default)]
pub(in crate::core) struct OnConnection {
    connection: Option<ConnectionId>,
    peer: Option<Arc<PeerIdentity>>,
    /// The authenticated peer a worker's message is for.
    meant_for: Option<Box<PeerAt>>,
}

impl OnConnection {
    pub(in crate::core) fn of(packet: &UdpPacket) -> Self {
        Self {
            connection: packet.connection,
            peer: packet.peer.clone(),
            meant_for: packet.meant_for.clone(),
        }
    }
}

/// Whom a message is for, or from, beside the address it goes to.
#[derive(Debug, Clone)]
pub(in crate::core) enum Whose {
    /// Whoever is at the address.
    Address,
    /// For a worker, in the name of the peer that sent it, if any is authenticated.
    From(Option<Arc<PeerIdentity>>),
    /// For a worker, this proxy's own word that its request reached nobody.
    Unreached,
    For(Recipient),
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
            Self::From(peer) => {
                let origin = peer.as_ref().map_or(Origin::Nobody, Origin::Peer);
                endpoint.pass_on(bytes, dst, origin).await
            }
            Self::Unreached => endpoint.pass_on(bytes, dst, Origin::Unreached).await,
            Self::For(recipient) => endpoint.send_on(bytes, dst, recipient).await,
        }
    }
}

impl ProxyCore {
    /// Whom the request `msg`, forwarded on `egress`, is for or from.
    pub(in crate::core) fn whose_request(
        &self,
        msg: &SipMessage,
        arrival: Arrival<'_>,
        egress: Face,
    ) -> Whose {
        let Some(on) = arrival.on else { return Whose::Address };
        match egress {
            Face::Internal => Whose::From(on.peer.as_ref().map(|peer| as_told(peer, msg))),
            Face::External => match &on.meant_for {
                Some(peer) => Whose::For(Recipient::Peer((**peer).clone())),
                None => Whose::Address,
            },
        }
    }

    /// Whom the response `msg`, relayed on `egress`, is for or from, and where it goes
    /// once the connection its request came in on is closed: `ours` is the Via this
    /// proxy pushed on that request and `next` the one of the hop that sent it. A
    /// connection is named by a worker's answer alone: a peer may write any there.
    pub(in crate::core) fn whose_response(
        &self,
        msg: &SipMessage,
        arrival: Arrival<'_>,
        (ours, next): (&Via, &Via),
        egress: Face,
    ) -> (Whose, Option<SocketAddr>) {
        let Some(on) = arrival.on else { return (Whose::Address, None) };
        if egress == Face::Internal {
            return (Whose::From(on.peer.as_ref().map(|peer| as_told(peer, msg))), None);
        }
        if arrival.face == Face::External {
            return (Whose::Address, None);
        }
        let peer = on.meant_for.as_deref();
        let connection = self.connection_named_by(ours).and_then(|number| {
            let name = peer.map(|peer| &peer.name);
            self.endpoint_of(egress).connection_of(number, name)
        });
        let whose = match (connection, peer) {
            (Some(connection), _) => Whose::For(Recipient::Connection(connection)),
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
                let in_its_place = |peer: &PeerAt| self.standing_for(peer);
                (Whose::From(on.meant_for.as_deref().map(in_its_place)), Some(arrival.src))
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
    fn standing_for(&self, PeerAt { name, last_at }: &PeerAt) -> Arc<PeerIdentity> {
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
    let opens_a_call = match msg {
        SipMessage::Request(req) => *req.method() == Method::Invite && req.to().tag().is_none(),
        SipMessage::Response(_) => false,
    };
    if opens_a_call || peer.certificate.is_none() {
        return peer.clone();
    }
    Arc::new(PeerIdentity { certificate: None, ..(**peer).clone() })
}

#[cfg(test)]
#[path = "connections_tests.rs"]
pub(in crate::core) mod tests;
