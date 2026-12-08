//! Multipart bodies (RFC 2045, RFC 2046 §5.1), both directions: a body is
//! read only as a [`Multipart`], the one value that exists once the body has
//! read under every rule at every nesting level ([`Multipart::read`]), and
//! every reader here is a view of it; [`compose`] frames entity parts into
//! one body plus the `Content-Type` that describes it. A body that does not
//! read holds no parts and no description, and lies outside every part.
//!
//! Three properties the callers depend on:
//!
//! - **A part's payload rides byte-exact.** The framing adds the delimiter's
//!   own CRLF and never a byte of the content, so a read part recomposes to
//!   the same bytes.
//! - **The boundary is derived from the parts.** A body composed twice from the
//!   same parts frames identically, so a replay is reproducible; the derived
//!   boundary has one length, 25 of RFC 2046 §5.1.1's 70 characters, and no
//!   part holds it, in its head or its payload.
//! - **A part header line is written whole or not at all.** Its name is a
//!   `token` and its value holds no CR, LF or NUL (RFC 2045 §3), or the line
//!   is refused, never framed.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::header::{HeaderId, HeaderName, HeaderValue, MediaType, ParamValue};
use crate::header_table::HeaderTable;
use crate::sip_str::SipStr;
use crate::whitespace;
use crate::write_check::WriteRefusal;

/// One entity part: its media type, any further entity headers it states, and
/// its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    /// The part's `Content-Type`, parameters included.
    pub content_type: String,
    /// Further entity headers, `(name, value)`, in the order they are emitted —
    /// `Content-ID`, `Content-Disposition`, `Content-Transfer-Encoding`.
    pub headers: Vec<(String, String)>,
    /// The part's content, exactly as it goes on the wire; base64 in a
    /// serialized form.
    #[serde(with = "payload_base64")]
    pub payload: Vec<u8>,
}

/// A part's bytes as standard base64 text in a serialized form.
mod payload_base64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

impl MultipartPart {
    /// A part of `content_type` carrying `payload` and no further headers.
    pub fn new(content_type: impl Into<String>, payload: Vec<u8>) -> Self {
        MultipartPart { content_type: content_type.into(), headers: Vec::new(), payload }
    }

    /// The same part with one more entity header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// A read part as a draft: its type as written (its container's default when
/// it states none), every other field of its head in wire order, its content.
impl From<&Part> for MultipartPart {
    fn from(part: &Part) -> Self {
        let headers = part.head().fields_but(&[SingleField::ContentType]);
        MultipartPart {
            content_type: part.content_type().to_string(),
            headers: headers.map(|f| (f.name().to_string(), f.value().to_string())).collect(),
            payload: part.content().to_vec(),
        }
    }
}

/// A composed multipart body: the bytes, and the `Content-Type` value that
/// frames them (the container type with the boundary this composition used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composed {
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Why a multipart body could not be composed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartError {
    /// The container type is not a `multipart/…` type.
    NotMultipart { content_type: String },
    /// A multipart body with no parts frames nothing (RFC 2046 §5.1.1 requires
    /// at least one encapsulation).
    NoParts,
    /// The caller stated a boundary that occurs inside a part, its head or its
    /// payload, so a line of the part could start like a delimiter that is
    /// none, or the delimiter would split a part rather than separate two.
    BoundaryInPart { boundary: String },
    /// A part's `Content-Type` or header line cannot be written whole.
    Unwritable(WriteRefusal),
}

impl std::fmt::Display for MultipartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MultipartError::NotMultipart { content_type } => {
                write!(f, "{content_type:?} is not a multipart media type")
            }
            MultipartError::NoParts => write!(f, "a multipart body states no parts"),
            MultipartError::BoundaryInPart { boundary } => {
                write!(f, "the stated boundary {boundary:?} occurs inside a part")
            }
            MultipartError::Unwritable(refusal) => write!(f, "a part line: {refusal}"),
        }
    }
}

impl std::error::Error for MultipartError {}

/// Frame `parts` under `container_type` (`multipart/mixed`, `multipart/related`,
/// …).
///
/// A container type that already names a `boundary` uses it, and is refused
/// when a part (its head or its payload) contains it; otherwise the boundary is
/// derived from the parts, one no part holds.
pub fn compose(container_type: &str, parts: &[MultipartPart]) -> Result<Composed, MultipartError> {
    let media = MediaType::parse(&SipStr::owned(container_type)).ok();
    if !media.as_ref().is_some_and(MediaType::is_multipart) {
        return Err(MultipartError::NotMultipart { content_type: container_type.to_string() });
    }
    if parts.is_empty() {
        return Err(MultipartError::NoParts);
    }
    if let Some(refusal) = parts.iter().find_map(part_refusal) {
        return Err(MultipartError::Unwritable(refusal));
    }
    let stated = media
        .as_ref()
        .and_then(|m| m.param("boundary"))
        .and_then(|v| v.as_str().map(str::to_string));
    let boundary = match &stated {
        Some(boundary) => {
            if parts.iter().any(|p| holds(p, boundary)) {
                return Err(MultipartError::BoundaryInPart { boundary: boundary.clone() });
            }
            boundary.clone()
        }
        None => derive_boundary(parts),
    };
    let body = frame(&boundary, parts);
    let content_type = match stated {
        Some(_) => container_type.to_string(),
        None => format!("{container_type};boundary={boundary}"),
    };
    Ok(Composed { content_type, body })
}

/// The body of `parts` framed under `boundary` (RFC 2046 §5.1.1): a delimiter
/// line per part, its `Content-Type` and further entity headers, a blank line,
/// the content, and the closing delimiter.
fn frame(boundary: &str, parts: &[MultipartPart]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for part in parts {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(b"Content-Type: ");
        body.extend_from_slice(part.content_type.as_bytes());
        body.extend_from_slice(b"\r\n");
        for (name, value) in &part.headers {
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(b": ");
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&part.payload);
        // The CRLF before the next delimiter belongs to the delimiter, never to
        // the content: a payload ending in 0x0a survives byte-exact.
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");
    body
}

/// A message body as the readers of its description take it: its media type
/// and, under `multipart/…`, the body read.
struct MessageBody {
    media: MediaType,
    framed: Option<Multipart>,
}

/// The body `body` of a message typed `content_type` and described by
/// `entity_headers`, or `None` where the type does not read, a
/// `Content-Encoding` the stack does not decode is stated, or a multipart
/// body does not read ([`Multipart::read`]).
fn message_body(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Option<MessageBody> {
    let media = MediaType::parse(&SipStr::owned(content_type?)).ok()?;
    let codings = entity_headers.iter().filter(|(name, _)| {
        HeaderName::known(whitespace::trim(name)) == Some(HeaderName::ContentEncoding)
    });
    coding::identity_only(codings.map(|(_, value)| value.as_str())).ok()?;
    let framed = if media.is_multipart() {
        Some(Multipart::read(&media, &Bytes::copy_from_slice(body)).ok()?)
    } else {
        None
    };
    Some(MessageBody { media, framed })
}

/// The `Content-Disposition` value among a message's `entity_headers`.
fn disposition_of(entity_headers: &[(String, String)]) -> Option<&str> {
    let mut found = entity_headers.iter().filter(|(name, _)| {
        whitespace::trim(name).eq_ignore_ascii_case(SingleField::ContentDisposition.name())
    });
    found.next().map(|(_, value)| value.as_str())
}

/// Which of the [`entity_parts`] of a message body holds the session
/// description [`sdp_range`] locates, nested or not: the part [`attach`]
/// lifts. `None` where the body holds none.
pub fn description_entity(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Option<usize> {
    let read = message_body(content_type, entity_headers, body)?;
    match &read.framed {
        Some(multipart) => multipart.description().map(|(index, _)| index),
        None => description::is_description(&read.media, disposition_of(entity_headers), body)
            .then_some(0),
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

/// The message's entity headers that describe a bare body as one part: every
/// `Content-` field but `Content-Type` and `Content-Length`.
fn describing_entity_headers(entity_headers: &[(String, String)]) -> Vec<(String, String)> {
    entity_headers
        .iter()
        .filter(|(name, _)| {
            let name = whitespace::trim(name);
            is_entity_header(name)
                && !is_content_type(name)
                && !name.eq_ignore_ascii_case("Content-Length")
                && !name.eq_ignore_ascii_case("MIME-Version")
        })
        .cloned()
        .collect()
}

fn is_content_type(name: &str) -> bool {
    name.eq_ignore_ascii_case(SingleField::ContentType.name())
}

/// Whether `name` is a MIME entity header (RFC 2045 §9: `MIME-Version` and every
/// `Content-` field) — a statement about the body the message carries, which
/// rides only with that body.
pub fn is_entity_header(name: &str) -> bool {
    const CONTENT: &[u8] = b"content-";
    let bytes = whitespace::trim(name).as_bytes();
    whitespace::trim(name).eq_ignore_ascii_case("MIME-Version")
        || (bytes.len() > CONTENT.len()
            && bytes.get(..CONTENT.len()).is_some_and(|head| head.eq_ignore_ascii_case(CONTENT)))
}

/// What `part` is framed from: its type, each head line's name and value, its
/// payload.
fn fields(part: &MultipartPart) -> impl Iterator<Item = &[u8]> {
    let head = part.headers.iter().flat_map(|(name, value)| [name.as_bytes(), value.as_bytes()]);
    std::iter::once(part.content_type.as_bytes()).chain(head).chain([part.payload.as_ref()])
}

/// Whether `boundary` occurs anywhere `part` is framed from.
fn holds(part: &MultipartPart, boundary: &str) -> bool {
    fields(part).any(|field| contains(field, boundary.as_bytes()))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}

/// One part LOCATED in a framed body: its entity headers read, its content
/// addressed as `offset`/`len` into the body itself — never copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedPart {
    /// The part's `Content-Type`, parameters included — `text/plain` where the
    /// block states none (RFC 2045 §5.2).
    pub content_type: String,
    /// The part's `Content-ID`, where it states one.
    pub content_id: Option<String>,
    /// Every further entity header, `(name, value)`, in wire order and with the
    /// part's own spelling — what a byte-exact replay has to put back
    /// (RFC 2045 §3).
    pub headers: Vec<(String, String)>,
    /// Every entity header but `Content-Type`, `Content-ID` included, in wire
    /// order and with the part's own spelling.
    pub entity_headers: Vec<(String, String)>,
    /// Every entity header, `Content-Type` included, as its name and the range
    /// of its value in the body [`decompose`] walked, folds included, in wire
    /// order.
    pub entity_spans: Vec<(String, std::ops::Range<usize>)>,
    /// Where the part's content starts in the body [`decompose`] walked.
    pub offset: usize,
    /// The content's length in bytes.
    pub len: usize,
}

impl From<&Part> for LocatedPart {
    fn from(part: &Part) -> Self {
        let head = part.head();
        let beyond = |own: &[SingleField]| -> Vec<(String, String)> {
            let kept = head.fields_but(own);
            kept.map(|f| (f.name().to_string(), f.value().to_string())).collect()
        };
        LocatedPart {
            content_type: part.content_type().to_string(),
            content_id: head.get(SingleField::ContentId).map(str::to_string),
            headers: beyond(&[SingleField::ContentType, SingleField::ContentId]),
            entity_headers: beyond(&[SingleField::ContentType]),
            entity_spans: head.fields().iter().map(|f| (f.name().to_string(), f.span())).collect(),
            offset: part.range().start,
            len: part.content().len(),
        }
    }
}

/// `body` read as a `multipart/mixed` body framed under `boundary`.
fn read_under(body: &[u8], boundary: &str) -> Result<Multipart, MultipartRefusal> {
    let media = MediaType::new("multipart/mixed")
        .with_param("boundary", ParamValue::Quoted(SipStr::owned(boundary)));
    Multipart::read(&media, &Bytes::copy_from_slice(body))
}

/// Each part of `body` framed under `boundary` (RFC 2046 §5.1), as
/// [`Multipart::read`] reads it under `multipart/mixed`: its head read and
/// the offsets of its content. A part stating no type is `text/plain`. A body
/// that does not read locates none.
pub fn decompose(body: &[u8], boundary: &str) -> Vec<LocatedPart> {
    read_under(body, boundary)
        .map_or_else(|_| Vec::new(), |read| read.parts().iter().map(LocatedPart::from).collect())
}

/// The ranges of `body` that no delimiter line and no part [`decompose`]
/// locates under `boundary` cover, in order: the preamble and what follows
/// the close delimiter's `--` (the epilogue), and the whole body when it does
/// not read (RFC 2046 §5.1.1).
pub fn outside_parts(body: &[u8], boundary: &str) -> Vec<std::ops::Range<usize>> {
    match read_under(body, boundary) {
        Ok(read) => {
            [read.preamble(), read.epilogue()].into_iter().filter(|r| !r.is_empty()).collect()
        }
        Err(_) if body.is_empty() => Vec::new(),
        Err(_) => std::iter::once(0..body.len()).collect(),
    }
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
pub fn sdp_range(
    content_type: &MediaType,
    disposition: Option<&str>,
    body: &[u8],
) -> Option<std::ops::Range<usize>> {
    if content_type.is_multipart() {
        return framed_description(content_type, &Bytes::copy_from_slice(body));
    }
    description::is_description(content_type, disposition, body).then_some(0..body.len())
}

/// Where the multipart `body` typed `media` holds its description.
fn framed_description(media: &MediaType, body: &Bytes) -> Option<std::ops::Range<usize>> {
    let read = Multipart::read(media, body).ok()?;
    read.description().map(|(_, part)| part.range())
}

/// Where the body of the message `headers` head holds its session
/// description, by its `Content-Type` and `Content-Disposition`
/// ([`sdp_range`]); `None` where the type does not read or names none, or a
/// `Content-Encoding` the stack does not decode is stated.
pub(crate) fn message_sdp_range(
    headers: &HeaderTable,
    body: &Bytes,
) -> Option<std::ops::Range<usize>> {
    if body.is_empty() {
        return None;
    }
    let line = headers.of_id(HeaderId::ContentType).next()?;
    let content_type = MediaType::parse(&line.value).ok()?;
    let codings = headers.of_id(HeaderId::ContentEncoding).map(|line| line.value.as_str());
    coding::identity_only(codings).ok()?;
    if content_type.is_multipart() {
        return framed_description(&content_type, body);
    }
    let disposition = headers.of_id(HeaderId::ContentDisposition).next();
    description::is_description(&content_type, disposition.map(|d| d.value.as_str()), body)
        .then_some(0..body.len())
}

/// Where `body` holds the session description of the message whose start
/// line and header block `head` holds: the head read as a stored message's is
/// (lenient, every bound off), then its first `Content-Type` and
/// `Content-Disposition` as a parsed message's ([`sdp_range`]); `None` where
/// the head does not read or names none.
pub fn head_sdp_range(head: &[u8], body: &[u8]) -> Option<std::ops::Range<usize>> {
    if body.is_empty() {
        return None;
    }
    let lines = crate::parser::lenient_header_fields(head).ok()?;
    message_sdp_range(&HeaderTable::new(lines), &Bytes::copy_from_slice(body))
}

mod attach;
pub use attach::{attach, Attached};

mod boundary;
use boundary::derive_boundary;
pub use boundary::Boundary;

pub(crate) mod coding;
mod description;

mod entity;
pub use entity::{PartField, PartHead, SingleField};

mod framing;

mod part_lines;
use part_lines::part_refusal;

mod refusal;
pub use refusal::MultipartRefusal;

mod value;
pub use value::{Multipart, Part};

#[cfg(test)]
mod tests;
