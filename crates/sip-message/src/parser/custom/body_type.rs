//! What ingress vouches for of a message's body: that the stack reads it as
//! its type says. A body states its Content-Type (RFC 3261 §20.15); a body
//! or part the stack reads, a `multipart/…` one or a session description
//! candidate ([`coding`]), states no Content-Encoding but `identity`, since
//! the stack decodes none (RFC 3261 §8.2.3), and no Content-Transfer-Encoding
//! but an identity one (RFC 2045 §6.2, §6.4); and a `multipart/…` one reads
//! whole ([`Multipart::read`]: RFC 2045, RFC 2046 §5.1). A request refused
//! for an encoding is answered `415`, any other refusal here `400`. A typed
//! body the stack sends is held to the same reading ([`typed_body_refusal`]);
//! an untyped one leaves as the draft holds it, which a 200 to OPTIONS under
//! `options-body-no-type` relays.

use bytes::Bytes;

use crate::error::{RefusalAnswer, SipParseError};
use crate::header::{HeaderId, HeaderValue as _, MediaType};
use crate::header_table::HeaderTable;
use crate::multipart::{coding, Multipart, MultipartRefusal};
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
    if headers.of_id(HeaderId::ContentType).next().is_none() {
        if options_200 && limits.exemptions.holds(&Exemption::OptionsBodyNoType) {
            return None;
        }
        return Some(SipParseError::new("A message body with no Content-Type (RFC 3261 §20.15)"));
    }
    let line = headers.of_id(HeaderId::ContentType).next()?;
    let media = MediaType::parse(&line.value).ok()?;
    typed_body_refusal(&media, coding::message_coding(headers, &media), body)
}

/// Why `body`, typed `media` and coded as `coded` says
/// ([`coding::body_coding`]), does not read: a coding the stack does not
/// decode, or a `multipart/…` body that does not read. The reading the
/// ingress runs, and the one a message the stack sends is held to.
pub(crate) fn typed_body_refusal(
    media: &MediaType,
    coded: Result<(), MultipartRefusal>,
    body: &Bytes,
) -> Option<SipParseError> {
    if body.is_empty() {
        return None;
    }
    let read = coded.and_then(|()| {
        if media.is_multipart() {
            Multipart::read(media, body).map(drop)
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
