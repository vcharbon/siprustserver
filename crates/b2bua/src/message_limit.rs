//! What a worker makes of a message past the limit set on its peer
//! ([`MessageLimit`]), as it is read from its connection: ahead of the ingress brake,
//! which judges what the limit passes.
//!
//! A refusal is stateless and leaves on the connection of the request. Outside a
//! dialog it is the worker's one 503. In a dialog it is a 500 with a `Retry-After`
//! ([`answer_later_in_dialog`](sip_txn::message_limit::answer_later_in_dialog)). The memo
//! of refused INVITEs takes each, so its ACK ends in the transaction layer.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::{CustomParser, Method, SipRequest};
use sip_net::limit::MessageLimit;
use sip_net::stream::PeerName;
use sip_net::traffic::Traffic;
use sip_net::types::{PreIngressAction, PreIngressHook};
use sip_txn::{message_limit, Verdict as Memo};

use crate::admission::Refusals;
use crate::ingress_brake::stateless;

/// `then` with `limit` asked before it, as [`sip_txn::message_limit::limited`] has it.
/// `refusals` is the worker's one instance.
pub fn limited(
    limit: Arc<dyn MessageLimit>,
    traffic: Arc<Traffic>,
    refusals: Refusals,
    parser: CustomParser,
    then: PreIngressHook,
) -> PreIngressHook {
    let refuse =
        move |req: &SipRequest, of: Option<&PeerName>, src| refuse(&refusals, (req, of), src);
    message_limit::limited(limit, traffic, parser, refuse, then)
}

/// The refusal of `req`; `None` for an INVITE a live transaction holds, which is that
/// transaction's to answer.
fn refuse(
    refusals: &Refusals,
    (req, of): (&SipRequest, Option<&PeerName>),
    src: SocketAddr,
) -> Option<PreIngressAction> {
    let reply = stateless(|req| refusals.answer_later(req), req, src);
    if *req.method() == Method::Invite && refusals.memo().refuse(req, of) == Memo::Held {
        return None;
    }
    Some(reply.unwrap_or(PreIngressAction::Drop))
}

#[cfg(test)]
mod tests;
