//! What a home whose messages come on connections changes for a transaction
//! (RFC 3261 §17, §18.2.2): no message is sent twice hop by hop (Timers A, E
//! and G), and an answer goes to the address its request came from, which names
//! the connection. Every hold keeps its length, Timers D, I and J included:
//! each also keeps a second final off the wire and an ACK its consumer has yet
//! to release.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::header::Via;
use sip_message::received::{reopened_destination, stamp_received, stamped_destination, Received};
use sip_message::sniff::is_response;
use sip_message::{SipMessage, SipRequest, SipResponse};
use sip_net::{SendError, SendErrorKind};
use sip_retransmit::{Ladder, Schedule};

use super::home::{HomeId, Homes, Served};
use super::key::ServerTxnId;
use super::owner::Owner;

/// Which homes receive on connections, by their place.
#[derive(Clone)]
pub(super) struct Reliable(Arc<[bool]>);

impl Reliable {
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

    /// [`Reliable::answered_at`].
    pub(super) fn answered_at(&self, via: &Via, src: SocketAddr, home: HomeId) -> SocketAddr {
        self.reliable.answered_at(via, src, home)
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

    /// Where the repeat `buf` of an answer leaves for from `home`: where its
    /// transaction answers while one is held, `dest` otherwise and for a
    /// request.
    pub(super) fn repeated_at(&self, buf: &[u8], dest: SocketAddr, home: HomeId) -> SocketAddr {
        if !self.is_reliable(home) {
            return dest;
        }
        let held = self.answer_of(buf).and_then(|answer| {
            ServerTxnId::of_response(&answer).and_then(|id| self.server_on(id, home)?.destination)
        });
        held.unwrap_or(dest)
    }

    /// Send `buf` over `served`, whose messages go on connections: an answer
    /// on the connection open with `dest`, else on one opened to where its Via
    /// listens; a request on any connection to `dest`.
    pub(super) async fn send_on_connection(
        &self,
        served: &Served,
        buf: &[u8],
        dest: SocketAddr,
    ) -> Result<(), SendError> {
        let endpoint = served.endpoint();
        if !is_response(buf) {
            return endpoint.send_to(buf, dest).await;
        }
        match endpoint.send_open(buf, dest).await {
            Err(e) if e.kind == SendErrorKind::NotConnected => {
                let answer = self.answer_of(buf);
                match answer.and_then(|answer| reopened_destination(answer.top_via())) {
                    Some(listening) => endpoint.send_to(buf, listening).await,
                    None => Err(e),
                }
            }
            sent => sent,
        }
    }

    fn answer_of(&self, buf: &[u8]) -> Option<SipResponse> {
        match self.parser.parse(buf) {
            Ok(SipMessage::Response(answer)) => Some(answer),
            _ => None,
        }
    }
}
