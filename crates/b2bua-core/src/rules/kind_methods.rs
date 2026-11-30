//! The methods a statement by message kind names. A request kind names a
//! method the stack sends inside a call: the in-dialog methods it relays or
//! originates ([`InDialogMethod`]), the ACK and the CANCEL. A response kind
//! names the answers to a method the stack receives inside a call, any
//! method but the ACK, which takes no answer (RFC 3261 §17.1.1.3), and the
//! CANCEL, which the transaction layer answers. A method compares
//! case-sensitively (RFC 3261 §7.1): another spelling of a method the stack
//! sends names no request it sends.

use call::message_kind::RequestKind;
use sip_message::char_class::is_token_char;
use sip_message::generators::InDialogMethod;
use sip_message::Method;

/// True iff the stack sends requests of `method` inside a call.
fn sent_in_a_call(method: &str) -> bool {
    let method = Method::from_wire(method);
    matches!(method, Method::Ack | Method::Cancel) || InDialogMethod::try_from(&method).is_ok()
}

/// True iff the stack answers a request of `method` received inside a call
/// itself or relays its answer: a method name is a `token` (RFC 3261 §25.1),
/// and neither an ACK nor a CANCEL is answered from the call.
fn answered_in_a_call(method: &str) -> bool {
    let token = !method.is_empty() && method.bytes().all(is_token_char);
    token && !matches!(Method::from_wire(method), Method::Ack | Method::Cancel)
}

/// True iff `request` names requests the stack sends inside a call.
pub fn names_sent(request: &RequestKind) -> bool {
    match request {
        RequestKind::Method(method) => sent_in_a_call(method),
        RequestKind::DialogCreatingInvite | RequestKind::ReInvite => true,
    }
}

/// True iff `request` names requests whose answers the stack sends from a
/// call.
pub fn names_answered(request: &RequestKind) -> bool {
    match request {
        RequestKind::Method(method) => answered_in_a_call(method),
        RequestKind::DialogCreatingInvite | RequestKind::ReInvite => true,
    }
}
