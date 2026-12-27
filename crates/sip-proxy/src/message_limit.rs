//! What the proxy makes of a message past the limit set on its peer
//! ([`MessageLimit`]), as it is read from its connection: a 503 outside a dialog, the one
//! this proxy refuses with, and in one a 500 with a `Retry-After`. Its memo of refusals
//! takes each, so the ACK of a refused INVITE goes no further.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_clock::Clock;
use sip_message::received::{stamp_received, Received};
use sip_message::{serialize, CustomParser, SipMessage, SipRequest};
use sip_net::limit::MessageLimit;
use sip_net::traffic::Traffic;
use sip_net::types::{PreIngressAction, PreIngressHook};
use sip_txn::message_limit::{self, answer_later_in_dialog};

use crate::refusals::Refusals;

/// The hook of a listener whose authenticated peers are held to `limit`, its verdicts
/// counted in `traffic`. `refusals` is the instance of the core that reads the listener.
pub fn limited(
    limit: Arc<dyn MessageLimit>,
    traffic: Arc<Traffic>,
    refusals: Arc<Refusals>,
    clock: Clock,
    parser: CustomParser,
) -> PreIngressHook {
    let accept: PreIngressHook = Arc::new(|_, _, _| PreIngressAction::Accept);
    let refuse = move |req: &SipRequest, _: &_, src| {
        let now_ms = u64::try_from(clock.now_ms()).unwrap_or(0);
        Some(refuse(&refusals, req, src, now_ms))
    };
    message_limit::limited(limit, traffic, parser, refuse, accept)
}

fn refuse(refusals: &Refusals, req: &SipRequest, src: SocketAddr, now_ms: u64) -> PreIngressAction {
    let Received { request, destination: to, .. } = stamp_received(req.clone(), src);
    let answer = if request.to().tag().is_none() {
        refusals.refuse(&request, src, now_ms)
    } else {
        refusals.preflight(&request, now_ms);
        answer_later_in_dialog(&request)
    };
    let Ok(answer) = answer else { return PreIngressAction::Drop };
    PreIngressAction::Reply { datagram: serialize(&SipMessage::Response(answer)), to }
}

#[cfg(test)]
mod tests;
