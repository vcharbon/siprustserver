//! A message body rebuilt around its session description (RFC 5621 §3): the
//! description [`sdp_range`](super::sdp_range) locates, lifted with its own
//! head, beside the parts a caller states.

use super::compose::framed;
use super::description::is_description;
use super::entity_headers::{
    describing_entity_headers, is_content_type, is_entity_header, rides_with_a_part,
};
use super::message::{disposition_of, message_body};
use super::part_lines::writable;
use super::{Boundary, MultipartError, MultipartPart, Part, SingleField};
use crate::whitespace;
use crate::write_check::{Position, WriteRefusal};

/// A message body built by [`attach`]: the bytes, the `Content-Type` that
/// describes them (`None` for no body), the further entity headers the
/// message itself states for them, `(name, value)` in emission order, and
/// what of the parts was left out: a line that cannot be written whole, a
/// part that does not read as one, or a line of a lifted part's head that is
/// no entity header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub refused: Vec<WriteRefusal>,
}

/// The body carrying the session description of `body` (typed `content_type`,
/// described by the message's `entity_headers`, located as [`sdp_range`](super::sdp_range)
/// locates it) beside `parts`, which replace every other part `body` carries
/// (RFC 5621 §3).
///
/// - a description and parts: `multipart/mixed`, the description first;
/// - no description, one part: that part is the body, its entity headers the
///   message's;
/// - no description, several parts: `multipart/mixed` of them;
/// - a description alone: that description, bare, its entity headers the
///   message's; nothing at all: no body.
///
/// A body carrying a part states `MIME-Version: 1.0` on the message (RFC 2045
/// §4). The description keeps its own entity headers in wire order, a bare
/// one those the message stated for it. A part's own `Content-Type` header
/// types it; its `MIME-Version` and any structural header never ride, the
/// description's included. A framed part keeps every other head line; a part
/// lifted to be the body lifts only its `Content-` lines, any other is left
/// out. A part header line that cannot be written whole is left out, and so
/// is a part, the description included, whose `Content-Type` cannot be
/// written or that does not read as a part ([`Part`]'s
/// `TryFrom<&MultipartPart>`); each left out is named in
/// [`Attached::refused`]. A framed description's head was read whole
/// ([`Multipart::read`](super::Multipart::read)), so each of its lines can be
/// written. A framed body that does not read back to its parts leaves no
/// body, its refusal named.
pub fn attach(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
    parts: &[MultipartPart],
) -> Attached {
    let mut refused = Vec::new();
    let description = description_part(content_type, entity_headers, body);
    let drafts: Vec<MultipartPart> = description
        .into_iter()
        .chain(parts.iter().map(normalized))
        .filter_map(|draft| writable(draft, &mut refused))
        .collect();
    let checked: Vec<Part> =
        drafts.iter().filter_map(|draft| checked(draft, &mut refused)).collect();
    let mime = if parts.is_empty() { Vec::new() } else { vec![mime_version()] };
    match checked.as_slice() {
        [] => no_body(refused),
        [one] => {
            let lifted = lifted_headers(one, &mut refused);
            Attached {
                content_type: Some(one.content_type().to_string()),
                headers: mime.into_iter().chain(lifted).collect(),
                body: one.content().to_vec(),
                refused,
            }
        }
        several => {
            let content_type =
                format!("multipart/mixed;boundary={}", Boundary::derive(several).as_str());
            match framed(&content_type, several) {
                Ok(body) => Attached {
                    content_type: Some(content_type),
                    headers: vec![mime_version()],
                    body,
                    refused,
                },
                Err(error) => {
                    refused.push(part_refusal(&error));
                    no_body(refused)
                }
            }
        }
    }
}

fn no_body(refused: Vec<WriteRefusal>) -> Attached {
    Attached { content_type: None, headers: Vec::new(), body: Vec::new(), refused }
}

/// `draft` as a part, or `None` with its refusal pushed onto `refused`.
fn checked(draft: &MultipartPart, refused: &mut Vec<WriteRefusal>) -> Option<Part> {
    Part::try_from(draft).map_err(|error| refused.push(part_refusal(&error))).ok()
}

/// What [`Attached::refused`] names for a part or a body left out for
/// `error`.
fn part_refusal(error: &MultipartError) -> WriteRefusal {
    match error {
        MultipartError::Unwritable(refusal) => refusal.clone(),
        other => WriteRefusal { position: Position::BodyPart, reason: other.to_string() },
    }
}

/// The head lines of `part`, lifted to be the message body, that become the
/// message's headers: its entity headers ([`is_entity_header`]) but its
/// `Content-Type`, in order. Any other line describes nothing of the message
/// (RFC 2045 §9) and is left out, each one pushed onto `refused`.
fn lifted_headers(part: &Part, refused: &mut Vec<WriteRefusal>) -> Vec<(String, String)> {
    let mut lifted = Vec::new();
    for field in part.head().fields_but(&[SingleField::ContentType]) {
        if is_entity_header(field.name()) {
            lifted.push((field.name().to_string(), field.value().to_string()));
        } else {
            let reason = format!("{}: no entity header, not lifted from its part", field.name());
            refused.push(WriteRefusal { position: Position::HeaderName, reason });
        }
    }
    lifted
}

fn mime_version() -> (String, String) {
    ("MIME-Version".to_string(), "1.0".to_string())
}

/// The session description `body` carries ([`sdp_range`](super::sdp_range))
/// as one part: a framed one with its own head, a bare one typed
/// `content_type` and described by the message's `entity_headers`. Its
/// `MIME-Version` and structural headers never ride.
fn description_part(
    content_type: Option<&str>,
    entity_headers: &[(String, String)],
    body: &[u8],
) -> Option<MultipartPart> {
    let read = message_body(content_type, entity_headers, body)?;
    let Some(multipart) = &read.framed else {
        let bare = is_description(&read.media, disposition_of(entity_headers), body);
        return bare.then(|| MultipartPart {
            content_type: whitespace::trim(content_type.unwrap_or_default()).to_string(),
            headers: describing_entity_headers(entity_headers),
            payload: body.to_vec(),
        });
    };
    let (_, found) = multipart.description()?;
    let mut part = MultipartPart::new(found.content_type(), found.content().to_vec());
    let head = found.head().fields_but(&[SingleField::ContentType]);
    let rides = head.filter(|f| rides_with_a_part(f.name()));
    part.headers = rides.map(|f| (f.name().to_string(), f.value().to_string())).collect();
    Some(part)
}

/// `part` as it is framed or lifted: a `Content-Type` among its headers types
/// it, and `MIME-Version` (the message's own) and structural headers such as
/// `Content-Length` (RFC 3261 §20.14, the message's framing) are dropped.
fn normalized(part: &MultipartPart) -> MultipartPart {
    let mut out = MultipartPart::new(part.content_type.clone(), part.payload.clone());
    for (name, value) in &part.headers {
        let name_trimmed = whitespace::trim(name);
        if is_content_type(name_trimmed) {
            out.content_type = value.clone();
        } else if rides_with_a_part(name_trimmed) {
            out.headers.push((name.clone(), value.clone()));
        }
    }
    out
}
