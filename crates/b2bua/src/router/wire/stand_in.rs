//! What leaves in the place of a final that states a key which may not leave
//! (ADR-0095): its request gets one all the same.

use sip_message::draft::ResponseDraft;
use sip_message::head_keys::head_states_key;
use sip_message::header::HeaderName;
use sip_message::{is_entity_header, read_stored, SipMessage, SipResponse};

/// What a response copies from its request (RFC 3261 §8.2.6.2), and the
/// length of its body, restated.
const OF_ITS_REQUEST: [HeaderName; 6] = [
    HeaderName::Via,
    HeaderName::From,
    HeaderName::To,
    HeaderName::CallId,
    HeaderName::CSeq,
    HeaderName::ContentLength,
];

/// The final that stands for the message `image`, the same for the same one:
/// that final without its body and what describes it, or a 500 that says
/// nothing of it where its head states a key. `None` for a message that is no
/// final.
pub(in crate::router) fn stand_in(image: &[u8]) -> Option<SipResponse> {
    let Ok(SipMessage::Response(stopped)) = read_stored(image) else { return None };
    if stopped.status() < 200 {
        return None;
    }
    let draft = if head_states_key(image) {
        let draft = ResponseDraft::keep(&stopped, |name| OF_ITS_REQUEST.contains(name));
        draft.with_status(500, "Server Internal Error")
    } else {
        ResponseDraft::keep(&stopped, |name| {
            *name == HeaderName::ContentLength || !is_entity_header(name.as_wire_str())
        })
    };
    draft.without_body().freeze().ok()
}
