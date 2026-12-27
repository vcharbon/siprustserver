//! The stateless answer to a request the parser refused (RFC 3261 §8.2.6,
//! §16.3): `400 Invalid Request`, `415 Unsupported Media Type` for a body the
//! stack does not process (§8.2.3), or `505 Version Not Supported` for another
//! SIP version (§21.5.6), built from the refused request's [`RequestPartial`],
//! never from a parsed message.

use super::emit;
use super::error::GenerateError;
use super::response::{echo_to, echo_via};
use crate::draft::ResponseDraft;
use crate::error::RefusalAnswer;
use crate::header::{warning_value, HeaderName};
use crate::parser::custom::partial::RequestPartial;
use crate::sip_str::SipStr;
use crate::types::SipResponse;

/// The status of the answer to a refused request whose refusal names no
/// other.
const INVALID_REQUEST_STATUS: u16 = 400;

/// The reason phrase of [`INVALID_REQUEST_STATUS`].
const INVALID_REQUEST_REASON: &str = "Invalid Request";

/// The status of the answer to a request whose body the stack does not
/// process.
const UNSUPPORTED_MEDIA_TYPE_STATUS: u16 = 415;

/// The reason phrase of [`UNSUPPORTED_MEDIA_TYPE_STATUS`].
const UNSUPPORTED_MEDIA_TYPE_REASON: &str = "Unsupported Media Type";

/// The status of the answer to a request of a SIP version other than 2.0.
const VERSION_NOT_SUPPORTED_STATUS: u16 = 505;

/// The reason phrase of [`VERSION_NOT_SUPPORTED_STATUS`].
const VERSION_NOT_SUPPORTED_REASON: &str = "Version Not Supported";

/// The warn-code a refusal's Warning carries: miscellaneous warning
/// (RFC 3261 §20.43).
const MISCELLANEOUS_WARNING: u16 = 399;

/// The answer `answer` names, `400 Invalid Request`, `415 Unsupported Media
/// Type` or `505 Version Not Supported`, to the request `partial` holds: Via,
/// From, To, Call-ID and CSeq echoed as received, the top Via stamped with the packet's
/// `source` host and port (§18.2.1, RFC 3581 §4), `to_tag` added to a To that
/// has none (§8.2.6.2), and `Warning: 399 <warn_agent> "<reason>"` naming the
/// refusal. A `415` states what the stack takes in place of what it refuses
/// (§21.4.13): `Accept-Encoding: identity` for an encoding, `Accept:
/// application/sdp` for a disposition, which no header can name (RFC 5621
/// §8.1).
pub fn generate_invalid_request(
    partial: &RequestPartial,
    answer: RefusalAnswer,
    reason: &str,
    warn_agent: &str,
    to_tag: &str,
    source: &(String, u16),
) -> Result<SipResponse, GenerateError> {
    let accepted = match answer {
        RefusalAnswer::InvalidRequest | RefusalAnswer::UnsupportedVersion => None,
        RefusalAnswer::UnsupportedEncoding => Some((HeaderName::AcceptEncoding, "identity")),
        RefusalAnswer::UnsupportedDisposition => Some((HeaderName::Accept, "application/sdp")),
    };
    let (status, phrase) = match answer {
        RefusalAnswer::InvalidRequest => (INVALID_REQUEST_STATUS, INVALID_REQUEST_REASON),
        RefusalAnswer::UnsupportedEncoding | RefusalAnswer::UnsupportedDisposition => {
            (UNSUPPORTED_MEDIA_TYPE_STATUS, UNSUPPORTED_MEDIA_TYPE_REASON)
        }
        RefusalAnswer::UnsupportedVersion => {
            (VERSION_NOT_SUPPORTED_STATUS, VERSION_NOT_SUPPORTED_REASON)
        }
    };
    let mut draft = ResponseDraft::new(status, SipStr::from_static(phrase));
    for (i, via) in partial.via_lines().iter().enumerate() {
        draft = echo_via(draft, via.clone(), (i == 0).then_some(source));
    }
    draft = draft.push_raw(HeaderName::From, partial.from_line().clone());
    draft = echo_to(
        draft,
        partial.to_line().clone(),
        status,
        partial.call_id_line().as_str(),
        Some(to_tag),
    );
    draft = draft
        .push_raw(HeaderName::CallId, partial.call_id_line().clone())
        .push_raw(HeaderName::CSeq, partial.cseq_line().clone());
    if let Some((name, value)) = accepted {
        draft = draft.push_raw(name, SipStr::from_static(value));
    }
    draft = draft.push_raw(
        HeaderName::Warning,
        SipStr::owned(&warning_value(MISCELLANEOUS_WARNING, warn_agent, reason)),
    );
    emit::response(emit::framed(draft, Vec::new(), None))
}
