//! What ingress vouches for of a message's body: that the stack reads it as
//! its type says. A body states its Content-Type (RFC 3261 §20.15); a body the
//! stack reads, `application/sdp` or `multipart/…`, states no
//! Content-Encoding but `identity`, since the stack decodes none
//! (RFC 3261 §8.2.3); and a `multipart/…` one reads whole
//! ([`Multipart::read`]: RFC 2045, RFC 2046 §5.1). A request refused for an
//! encoding is answered `415`, any other refusal here `400`.

use bytes::Bytes;

use crate::error::{RefusalAnswer, SipParseError};
use crate::header::{HeaderId, HeaderValue as _, MediaType};
use crate::header_table::HeaderTable;
use crate::multipart::{coding, Multipart};
use crate::parser::{Exemption, SipParserLimits};

/// Why a message whose head is `headers` cannot carry `body`, `None` when it
/// can. `options_200` says the message is a 200 to OPTIONS, which
/// `options-body-no-type` lets carry an untyped body. A Content-Type line
/// that does not read is refused where the line is read, never here.
pub(super) fn body_type_refusal(
    headers: &HeaderTable,
    body: &Bytes,
    options_200: bool,
    limits: &SipParserLimits,
) -> Option<SipParseError> {
    if body.is_empty() {
        return None;
    }
    let Some(line) = headers.of_id(HeaderId::ContentType).next() else {
        if options_200 && limits.exemptions.holds(&Exemption::OptionsBodyNoType) {
            return None;
        }
        return Some(SipParseError::new("A message body with no Content-Type (RFC 3261 §20.15)"));
    };
    let media = MediaType::parse(&line.value).ok()?;
    if !coding::is_read(&media) {
        return None;
    }
    let codings = headers.of_id(HeaderId::ContentEncoding).map(|line| line.value.as_str());
    let read = coding::identity_only(codings).and_then(|()| {
        if media.is_multipart() {
            Multipart::read(&media, body).map(drop)
        } else {
            Ok(())
        }
    });
    let refusal = read.err()?;
    let answer = if refusal.is_encoding() {
        RefusalAnswer::UnsupportedEncoding
    } else {
        RefusalAnswer::InvalidRequest
    };
    let reason = format!("Content-Type {:?} body: {refusal}", media.token());
    Some(SipParseError::new(reason).with_answer(answer))
}
