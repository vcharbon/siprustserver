//! What a worker makes of a message past the limit set on its peer
//! ([`MessageLimit`]), as it is read from its connection: ahead of the ingress brake,
//! which judges what the limit passes.
//!
//! A refusal is stateless and leaves on the connection of the request. Outside a
//! dialog it is the worker's one 503. In a dialog it is a 500 with a `Retry-After`
//! (RFC 3261 §14.2): a 503 there would have the peer send this side nothing for a
//! while (§21.5.4), its BYE included. The memo of refused INVITEs takes each, so its ACK
//! ends in the transaction layer.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::{CustomParser, Method, SipMessage, SipRequest};
use sip_net::limit::{judge, LimitVerdict, MessageLimit, PeerMessage};
use sip_net::stream::PeerName;
use sip_net::traffic::{MessageKind, Traffic};
use sip_net::types::{PreIngressAction, PreIngressHook};
use sip_net::{Arrival, QueueLoad};
use sip_txn::Verdict as Memo;

use crate::admission::{class_of, Class, Refusals};
use crate::ingress_brake::stateless;

/// `then` with `limit` asked before it of each message of an authenticated peer, its
/// verdicts counted in `traffic`. `parser` is the process's one parser, and `refusals`
/// the worker's one instance. A datagram, and a message of a listener that
/// authenticates nobody, meets `then` alone.
pub fn limited(
    limit: Arc<dyn MessageLimit>,
    traffic: Arc<Traffic>,
    refusals: Refusals,
    parser: CustomParser,
    then: PreIngressHook,
) -> PreIngressHook {
    Arc::new(move |arrival: &mut Arrival, src: SocketAddr, load: QueueLoad| {
        let Some(peer) = arrival.peer().cloned() else { return then(arrival, src, load) };
        let (transport, len) = (arrival.transport(), arrival.raw().len());
        let written = MessageKind::of_written(arrival.raw());
        let (kind, request) = match arrival.parse(&parser) {
            Ok(Ok(message @ SipMessage::Request(request))) => {
                (MessageKind::of(message), Some(request))
            }
            Ok(Ok(message)) => (MessageKind::of(message), None),
            _ => (written, None),
        };
        let class = request.filter(|req| *req.method() == Method::Invite).map(class_of);
        let message = PeerMessage {
            peer: &peer,
            transport,
            kind,
            len,
            opens_a_call: matches!(class, Some(Class::Normal | Class::Emergency)),
            is_emergency: class == Some(Class::Emergency),
        };
        match (judge(&*limit, &message, &traffic), request) {
            (LimitVerdict::Pass, _) => then(arrival, src, load),
            (LimitVerdict::Close, _) => PreIngressAction::Close,
            (LimitVerdict::Refuse, None) => PreIngressAction::Drop,
            (LimitVerdict::Refuse, Some(req)) => {
                let refused = refuse(&refusals, (req, &peer.name), src);
                refused.unwrap_or_else(|| then(arrival, src, load))
            }
        }
    })
}

/// The refusal of `req`; `None` for an INVITE a live transaction holds, which is that
/// transaction's to answer.
fn refuse(
    refusals: &Refusals,
    (req, of): (&SipRequest, &PeerName),
    src: SocketAddr,
) -> Option<PreIngressAction> {
    let reply = stateless(|req| refusals.answer_later(req), req, src);
    if *req.method() == Method::Invite && refusals.memo().refuse(req, Some(of)) == Memo::Held {
        return None;
    }
    Some(reply.unwrap_or(PreIngressAction::Drop))
}

#[cfg(test)]
mod tests;
