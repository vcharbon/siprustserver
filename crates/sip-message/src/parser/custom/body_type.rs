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
//! `options-body-no-type` relays. A tool's reading ([`BodyReading::Aside`])
//! hands a typed body's refusal back beside the message; a body with no
//! Content-Type stays a refusal of the message under every reading.

use bytes::Bytes;

use crate::error::{RefusalAnswer, SipParseError};
use crate::header::{HeaderId, HeaderValue as _, MediaType};
use crate::header_table::HeaderTable;
use crate::multipart::{coding, Multipart, MultipartRefusal};
use crate::parser::{Exemption, SipParserLimits};

/// What a parse does with a body that does not read as its type says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyReading {
    /// The body's refusal is the message's.
    AsTyped,
    /// The body's refusal is handed back beside the message, its body left
    /// as bytes.
    Aside,
}

/// Why a message cannot carry its body.
#[derive(Debug)]
pub(super) enum BodyRefusal {
    /// The head states no Content-Type over a body (RFC 3261 §20.15).
    Untyped(SipParseError),
    /// The body does not read as its Content-Type says
    /// ([`typed_body_refusal`]).
    Unread(SipParseError),
}

impl BodyReading {
    /// `refusal` held under this reading: `Err` the message's refusal, `Ok`
    /// the body's refusal handed back beside the message, if any.
    pub(super) fn hold(
        self,
        refusal: Option<BodyRefusal>,
    ) -> Result<Option<SipParseError>, SipParseError> {
        match (refusal, self) {
            (None, _) => Ok(None),
            (Some(BodyRefusal::Unread(refusal)), BodyReading::Aside) => Ok(Some(refusal)),
            (Some(BodyRefusal::Untyped(refusal) | BodyRefusal::Unread(refusal)), _) => Err(refusal),
        }
    }
}

/// Why a message whose head is `headers` cannot carry `body`, `None` when it
/// can. `options_200` says the message is a 200 to OPTIONS, which
/// `options-body-no-type` lets carry an untyped body. A Content-Type line
/// that does not read is refused where the line is read, never here.
pub(super) fn body_type_refusal(
    headers: &HeaderTable,
    body: &Bytes,
    options_200: bool,
    limits: &SipParserLimits,
) -> Option<BodyRefusal> {
    if body.is_empty() {
        return None;
    }
    let Some(line) = headers.of_id(HeaderId::ContentType).next() else {
        if options_200 && limits.exemptions.holds(&Exemption::OptionsBodyNoType) {
            return None;
        }
        return Some(BodyRefusal::Untyped(SipParseError::new(
            "A message body with no Content-Type (RFC 3261 §20.15)",
        )));
    };
    let media = MediaType::parse(&line.value).ok()?;
    typed_body_refusal(&media, coding::message_coding(headers, &media), body)
        .map(BodyRefusal::Unread)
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
