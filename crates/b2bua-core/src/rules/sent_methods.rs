//! The methods the stack sends inside a call, as a statement or an
//! advertisement by message kind names them: the in-dialog methods it relays
//! or originates ([`InDialogMethod`]), the ACK and the CANCEL. A method
//! compares case-sensitively (RFC 3261 §7.1): another spelling names no
//! message.

use call::message_kind::RequestKind;
use sip_message::generators::InDialogMethod;
use sip_message::Method;

/// True iff the stack sends requests of `method` inside a call.
fn sent_in_a_call(method: &str) -> bool {
    let method = Method::from_wire(method);
    matches!(method, Method::Ack | Method::Cancel) || InDialogMethod::try_from(&method).is_ok()
}

/// True iff `request` names requests the stack sends inside a call.
pub fn names_sent(request: &RequestKind) -> bool {
    match request {
        RequestKind::Method(method) => sent_in_a_call(method),
        RequestKind::DialogCreatingInvite | RequestKind::ReInvite => true,
    }
}

/// True iff `request` names requests the stack sends inside a call with an
/// advertisement of its own: every one [`names_sent`] names but the ACK, which
/// admits none (RFC 3261 §20 Table 2), and the CANCEL, minted with none.
pub fn advertised_on(request: &RequestKind) -> bool {
    names_sent(request) && !request.is_method("ACK") && !request.is_method("CANCEL")
}
