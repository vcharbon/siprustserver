//! The messages both ways, counted by authenticated peer
//! ([`TransactionConfig::traffic`](crate::TransactionConfig)): what a home received and
//! a parser read, and what left.

use sip_message::SipMessage;
use sip_net::stream::PeerName;
use sip_net::traffic::{Direction, MessageKind};
use sip_net::types::SendErrorKind;
use sip_net::SendError;

use super::home::{HomeId, Homes, Served};
use super::owner::Owner;

impl Owner {
    /// Counts `buf`, for `peer`, among the messages of `served` where it was `sent`,
    /// else among those no connection took to that peer.
    pub(super) fn count_out(
        &self,
        served: &Served,
        (buf, peer): (&[u8], Option<&PeerName>),
        sent: &Result<(), SendError>,
    ) {
        let row = self.traffic.of(peer);
        match sent {
            Ok(()) => {
                let kind = MessageKind::of_written(buf);
                row.message(served.transport(), Direction::Out, kind)
            }
            Err(e) if e.kind == SendErrorKind::NotConnected && peer.is_some() => row.unreached(),
            Err(_) => {}
        }
    }

    /// Counts `message`, which this turn received on `home`, whatever becomes of it.
    pub(super) fn count_in(&self, message: &SipMessage, (homes, home): (&Homes, HomeId)) {
        let Some(served) = homes.get(home) else { return };
        let row = self.traffic.of(self.sender.as_ref().map(|sender| &sender.name));
        row.message(served.transport(), Direction::In, MessageKind::of(message));
    }

    /// Counts what this turn received among the messages its sender sent for a
    /// transaction of another peer.
    pub(super) fn count_stray(&self) {
        self.traffic.of(self.sender.as_ref().map(|sender| &sender.name)).strayed();
    }
}
