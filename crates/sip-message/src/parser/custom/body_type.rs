//! What ingress vouches for of a message's body: that the stack reads it as
//! its type says. A body states its Content-Type (RFC 3261 §20.15); a body
//! or part the stack reads, a `multipart/…` one or a session description
//! candidate ([`coding`]), states no Content-Encoding but `identity`, since
//! the stack decodes none (RFC 3261 §8.2.3), and no Content-Transfer-Encoding
//! but an identity one (RFC 2045 §6.2, §6.4); and a `multipart/…` one reads
//! whole ([`Multipart::read`]: RFC 2045, RFC 2046 §5.1). A request refused
//! for an encoding is answered `415`, any other refusal here `400`. A user
//! agent's ingress ([`SipParserLimits::user_agent`]) also refuses `415` a
//! session description under a disposition the stack does not serve for one
//! ([`unserved_required`]) in an INVITE or an UPDATE: a PRACK is owed a 2xx
//! (RFC 3262 §3), an ACK or a response draws no answer to refuse it with, and
//! every other request negotiates no session. A typed body the stack sends is held to the reading of its
//! type ([`typed_body_refusal`]); an untyped one leaves as the draft holds it,
//! which a 200 to OPTIONS under `options-body-no-type` relays. A tool's reading ([`BodyReading::Aside`])
//! hands a typed body's refusal back beside the message; a body with no
//! Content-Type stays a refusal of the message under every reading.

use bytes::Bytes;

use crate::error::{RefusalAnswer, SipParseError};
use crate::header::{HeaderId, HeaderValue as _, MediaType};
use crate::header_table::HeaderTable;
use crate::method::Method;
use crate::multipart::{coding, unserved_required, Multipart, MultipartRefusal};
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

/// The message a body rides, as the body rules tell messages apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Carrier {
    /// A request that may offer and may be refused: an INVITE or an UPDATE
    /// (RFC 3261 §13.2.1, RFC 3311 §5.2).
    Offers,
    /// A 200 to OPTIONS, which `options-body-no-type` lets carry an untyped
    /// body.
    OptionsAnswer,
    /// Any other message.
    Other,
}

impl Carrier {
    /// The carrier a request of `method` is.
    pub(super) fn request(method: &str) -> Self {
        match Method::from_wire(method) {
            Method::Invite | Method::Update => Self::Offers,
            _ => Self::Other,
        }
    }

    /// The carrier a response of `status` to `method` is.
    pub(super) fn response(status: u16, method: &Method) -> Self {
        if status == 200 && *method == Method::Options {
            Self::OptionsAnswer
        } else {
            Self::Other
        }
    }
}

/// Why a message cannot carry its body.
#[derive(Debug)]
pub(super) enum BodyRefusal {
    /// The head states no Content-Type over a body (RFC 3261 §20.15).
    Untyped(SipParseError),
    /// The body does not read as its Content-Type says
    /// ([`typed_body_refusal`]), or holds a session description required
    /// under a disposition the stack does not serve for one.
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

/// Why the message `carrier`, whose head is `headers`, cannot carry `body`,
/// `None` when it can. A Content-Type line that does not read is refused
/// where the line is read, never here.
pub(super) fn body_type_refusal(
    headers: &HeaderTable,
    body: &Bytes,
    carrier: Carrier,
    limits: &SipParserLimits,
) -> Option<BodyRefusal> {
    if body.is_empty() {
        return None;
    }
    let Some(line) = headers.of_id(HeaderId::ContentType).next() else {
        if carrier == Carrier::OptionsAnswer
            && limits.exemptions.holds(&Exemption::OptionsBodyNoType)
        {
            return None;
        }
        return Some(BodyRefusal::Untyped(SipParseError::new(
            "A message body with no Content-Type (RFC 3261 §20.15)",
        )));
    };
    let media = MediaType::parse(&line.value).ok()?;
    let framed = match read_typed(&media, coding::message_coding(headers, &media), body) {
        Ok(framed) => framed,
        Err(refusal) => return Some(BodyRefusal::Unread(refusal)),
    };
    if carrier != Carrier::Offers || !limits.user_agent {
        return None;
    }
    let disposition = headers.of_id(HeaderId::ContentDisposition).next();
    let disposition = disposition.map(|line| line.value.as_str());
    let unserved = unserved_required(&media, disposition, body, framed.as_ref())?;
    let reason = format!(
        "Content-Type {:?} body: a session description is required under \
         Content-Disposition {unserved:?}, which the stack does not serve for one \
         (RFC 3261 §8.2.3, RFC 5621 §8.4)",
        media.token()
    );
    let refusal = SipParseError::new(reason).with_answer(RefusalAnswer::UnsupportedDisposition);
    Some(BodyRefusal::Unread(refusal))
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
    read_typed(media, coded, body).err()
}

/// The reading [`typed_body_refusal`] refuses by: the parts of a
/// `multipart/…` `body`, `None` for one of another type.
fn read_typed(
    media: &MediaType,
    coded: Result<(), MultipartRefusal>,
    body: &Bytes,
) -> Result<Option<Multipart>, SipParseError> {
    let read =
        coded.and_then(|()| media.is_multipart().then(|| Multipart::read(media, body)).transpose());
    read.map_err(|refusal| unread(media, &refusal))
}

/// The refusal of a message whose body typed `media` does not read, for
/// `refusal`.
fn unread(media: &MediaType, refusal: &MultipartRefusal) -> SipParseError {
    let answer = if refusal.is_encoding() {
        RefusalAnswer::UnsupportedEncoding
    } else {
        RefusalAnswer::InvalidRequest
    };
    let reason = format!("Content-Type {:?} body: {refusal}", media.token());
    SipParseError::new(reason).with_answer(answer)
}
