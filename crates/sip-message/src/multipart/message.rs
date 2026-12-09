//! The readers of a message body: its entity parts and where it holds its
//! session description, each a view of the body read ([`Multipart::read`])
//! when it is `multipart/…`.

use std::ops::Range;

use bytes::Bytes;

use super::description::is_description;
use super::entity_headers::describing_entity_headers;
use super::{coding, Multipart, MultipartPart, SingleField};
use crate::header::{HeaderId, HeaderName, HeaderValue, MediaType};
use crate::header_table::HeaderTable;
use crate::sip_str::SipStr;
use crate::whitespace;

/// A message body as the readers of its description take it: its media type
/// and, under `multipart/…`, the body read.
pub(super) struct MessageBody {
    pub(super) media: MediaType,
    pub(super) framed: Option<Multipart>,
}

/// The body `body` of a message typed `content_type` and described by
/// `entity_headers`, or `None` where the type does not read, a coding the
/// stack does not decode is stated ([`coding::body_coding`]), or a multipart
/// body does not read ([`Multipart::read`]).
pub(super) fn message_body(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Option<MessageBody> {
    let media = MediaType::parse(&SipStr::owned(content_type?)).ok()?;
    let codings = values_of(entity_headers, &HeaderName::ContentEncoding);
    let transfer = values_of(entity_headers, &HeaderName::ContentTransferEncoding).next();
    coding::body_coding(&media, disposition_of(entity_headers), codings, transfer).ok()?;
    let framed = if media.is_multipart() {
        Some(Multipart::read(&media, &Bytes::copy_from_slice(body)).ok()?)
    } else {
        None
    };
    Some(MessageBody { media, framed })
}

/// The values of the `header` lines among a message's `entity_headers`, in
/// order.
fn values_of<'a>(
    entity_headers: &'a [(String, String)],
    header: &'a HeaderName,
) -> impl Iterator<Item = &'a str> + 'a {
    let named = entity_headers.iter().filter(move |(name, _)| {
        HeaderName::known(whitespace::trim(name)).as_ref() == Some(header)
    });
    named.map(|(_, value)| value.as_str())
}

/// The `Content-Disposition` value among a message's `entity_headers`.
pub(super) fn disposition_of(entity_headers: &[(String, String)]) -> Option<&str> {
    let mut found = entity_headers.iter().filter(|(name, _)| {
        whitespace::trim(name).eq_ignore_ascii_case(SingleField::ContentDisposition.name())
    });
    found.next().map(|(_, value)| value.as_str())
}

/// Which of the [`entity_parts`] of a message body holds the session
/// description [`sdp_range`] locates, nested or not: the part
/// [`attach`](fn@super::attach) lifts. `None` where the body holds none.
pub fn description_entity(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Option<usize> {
    let read = message_body(content_type, entity_headers, body)?;
    match &read.framed {
        Some(multipart) => multipart.description().map(|(index, _)| index),
        None => is_description(&read.media, disposition_of(entity_headers), body).then_some(0),
    }
}

/// The entity parts a message body carries (RFC 2045 §2.4): each part of a
/// `multipart/…` body that reads ([`Multipart::read`]) with its entity
/// headers in wire order, none of one that does not; any other non-empty body
/// is one part typed `content_type`, its headers the message's
/// `entity_headers` that describe it (every `Content-` field but
/// `Content-Type` and `Content-Length`). No body, or no type, carries none.
pub fn entity_parts(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Vec<MultipartPart> {
    let Some(text) = content_type.filter(|_| !body.is_empty()) else {
        return Vec::new();
    };
    let media = MediaType::parse(&SipStr::owned(text)).ok();
    if media.as_ref().is_some_and(MediaType::is_multipart) {
        let read = message_body(content_type, entity_headers, body).and_then(|read| read.framed);
        return read.map_or_else(Vec::new, |read| read.parts().iter().map(Into::into).collect());
    }
    let headers = describing_entity_headers(entity_headers);
    vec![MultipartPart {
        content_type: whitespace::trim(text).to_string(),
        headers,
        payload: body.to_vec(),
    }]
}

/// The session description a body typed `content_type` carries, as the range
/// of `body` holding it, `None` where it holds none:
///
/// - the whole body under `application/sdp`, when `disposition` (the body's
///   `Content-Disposition` value, `None` when none is stated) is absent or
///   `session`, SDP's default (RFC 3261 §20.11, RFC 5621 §8.2);
/// - under `multipart/…`, the body read ([`Multipart::read`]), its
///   [`description`](Multipart::description): a part read by the same rule
///   with its own head, nested ones included, the first found in a `mixed`
///   (or any other) body, the last in an `alternative` one (RFC 2046 §5.1.4,
///   RFC 5621 §6.1). The disposition of a multipart body or part never hides
///   what it frames, and a body that does not read holds none.
///
/// The message's own codings are not among its inputs: a parsed message's
/// body that may be a description states none the stack does not decode
/// (ingress refuses it), and a reader of a message head checks them
/// ([`head_sdp_range`], [`description_entity`]).
pub fn sdp_range(
    content_type: &MediaType,
    disposition: Option<&str>,
    body: &[u8],
) -> Option<Range<usize>> {
    if content_type.is_multipart() {
        return framed_description(content_type, &Bytes::copy_from_slice(body));
    }
    is_description(content_type, disposition, body).then_some(0..body.len())
}

/// Where the multipart `body` typed `media` holds its description.
fn framed_description(media: &MediaType, body: &Bytes) -> Option<Range<usize>> {
    let read = Multipart::read(media, body).ok()?;
    read.description().map(|(_, part)| part.range())
}

/// Where the body of the message `headers` head holds its session
/// description, by its `Content-Type` and `Content-Disposition`
/// ([`sdp_range`]); `None` where the type does not read or names none, or a
/// coding the stack does not decode is stated ([`coding::message_coding`]).
pub(crate) fn message_sdp_range(headers: &HeaderTable, body: &Bytes) -> Option<Range<usize>> {
    if body.is_empty() {
        return None;
    }
    let line = headers.of_id(HeaderId::ContentType).next()?;
    let content_type = MediaType::parse(&line.value).ok()?;
    coding::message_coding(headers, &content_type).ok()?;
    if content_type.is_multipart() {
        return framed_description(&content_type, body);
    }
    let disposition = headers.of_id(HeaderId::ContentDisposition).next();
    is_description(&content_type, disposition.map(|d| d.value.as_str()), body)
        .then_some(0..body.len())
}

/// Where `body` holds the session description of the message whose start
/// line and header block `head` holds: the head read as a stored message's is
/// (lenient, every bound off), then its first `Content-Type` and
/// `Content-Disposition` as a parsed message's ([`sdp_range`]); `None` where
/// the head does not read or names none.
pub fn head_sdp_range(head: &[u8], body: &[u8]) -> Option<Range<usize>> {
    if body.is_empty() {
        return None;
    }
    let lines = crate::parser::lenient_header_fields(head).ok()?;
    message_sdp_range(&HeaderTable::new(lines), &Bytes::copy_from_slice(body))
}
