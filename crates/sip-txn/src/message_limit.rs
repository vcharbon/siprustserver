//! A limit on the messages of a peer ([`MessageLimit`]) asked as each is read from its
//! connection, ahead of any other hook, and what a request past it draws in a dialog.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateError, GenerateResponseOpts};
use sip_message::{
    CustomParser, Method, SipHeader, SipMessage, SipRequest, SipResponse, Transport,
};
use sip_net::limit::{judge, LimitVerdict, MessageLimit, PeerMessage, Sender};
use sip_net::stream::PeerName;
use sip_net::traffic::{MessageKind, Traffic};
use sip_net::types::{PreIngressAction, PreIngressHook};
use sip_net::{Arrival, QueueLoad};

use crate::invite_class::{class_of, InviteClass};

/// `then` with `limit` asked before it of each message that comes on a connection, its
/// verdicts counted in `traffic`. `parser` is the process's one parser. `refuse` answers a
/// request past the limit, of the peer it names if any, `None` leaving it to `then`. A
/// datagram, whose sender nothing proves, meets `then` alone.
pub fn limited(
    limit: Arc<dyn MessageLimit>,
    traffic: Arc<Traffic>,
    parser: CustomParser,
    refuse: impl Fn(&SipRequest, Option<&PeerName>, SocketAddr) -> Option<PreIngressAction>
        + Send
        + Sync
        + 'static,
    then: PreIngressHook,
) -> PreIngressHook {
    Arc::new(move |arrival: &mut Arrival, src: SocketAddr, load: QueueLoad| {
        let (transport, len) = (arrival.transport(), arrival.raw().len());
        if transport == Transport::Udp {
            return then(arrival, src, load);
        }
        let peer = arrival.peer().cloned();
        let sender = peer.as_deref().map_or(Sender::At(src), Sender::Named);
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
            sender,
            transport,
            kind,
            len,
            opens_a_call: matches!(class, Some(InviteClass::Normal | InviteClass::Emergency)),
            is_emergency: class == Some(InviteClass::Emergency),
        };
        match (judge(&*limit, &message, &traffic), request) {
            (LimitVerdict::Pass, _) => then(arrival, src, load),
            (LimitVerdict::Close, _) => PreIngressAction::Close,
            (LimitVerdict::Refuse, None) => PreIngressAction::Drop,
            (LimitVerdict::Refuse, Some(req)) => {
                let refused = refuse(req, sender.name(), src);
                refused.unwrap_or_else(|| then(arrival, src, load))
            }
        }
    })
}

/// How long a peer told to send less waits before it repeats a request of a dialog.
const RETRY_AFTER_S: u32 = 5;

/// The answer to `req`, a request of a dialog whose sender is to send less: a 500 with a
/// `Retry-After` (RFC 3261 §14.2). A 503 would have the peer send this side nothing for a
/// while (§21.5.4), its BYE included.
pub fn answer_later_in_dialog(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    answer_later(req, None)
}

/// [`answer_later_in_dialog`], under `to_tag` where `req` states none.
pub fn answer_later(
    req: &SipRequest,
    to_tag: Option<String>,
) -> Result<SipResponse, GenerateError> {
    let retry_after = ("Retry-After".to_string().into(), RETRY_AFTER_S.to_string().into());
    let opts = GenerateResponseOpts {
        to_tag,
        extra_headers: vec![SipHeader { name: retry_after.0, value: retry_after.1 }],
        ..Default::default()
    };
    generate_response(req, 500, "Server Internal Error", &opts)
}
