//! The one writer of multipart bodies (RFC 2046 §5.1.1): drafts checked into
//! [`Part`]s by the rules a read part meets, framed under a boundary, and the
//! bytes read back ([`Multipart::read`]) to the same parts before they are
//! returned. A body that does not read back is refused, never returned.

use bounds::Depth;
use bytes::Bytes;

use super::part_lines::part_refusal;
use super::value::{part_at, MAX_DEPTH};
use super::{Boundary, Multipart, MultipartPart, MultipartRefusal, Part};
use crate::header::{HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;
use crate::write_check::WriteRefusal;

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
    /// The container type does not read as a `multipart/…` media type.
    NotMultipart { content_type: String },
    /// A multipart body with no parts frames nothing (RFC 2046 §5.1.1 requires
    /// at least one encapsulation).
    NoParts,
    /// The caller stated a boundary off RFC 2046 §5.1.1's form, or stated
    /// the parameter with no value.
    BoundaryForm { boundary: String },
    /// The caller stated a boundary that occurs inside a part, case aside, in
    /// a head line or the content (RFC 2046 §5.1.1: it must not), so a line of the part
    /// could start like a delimiter that is none, or the delimiter would
    /// split a part rather than separate two.
    BoundaryInPart { boundary: String },
    /// A part's `Content-Type` or header line cannot be written whole.
    Unwritable(WriteRefusal),
    /// A part does not read as a part of a body would
    /// ([`Multipart::read`]'s rules): a field stated twice that a part states
    /// once, a type that is no media type, a coding the stack does not read,
    /// a `multipart/…` content that does not read.
    Part(MultipartRefusal),
    /// The framed body does not read back.
    ReadBack(MultipartRefusal),
    /// The framed body reads back to other parts than those framed.
    OtherParts,
    /// The body does not read under its type to a part whose content lies
    /// at the range named ([`DescriptionAt`](super::DescriptionAt)).
    NotAPart,
}

impl std::fmt::Display for MultipartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MultipartError::NotMultipart { content_type } => {
                write!(f, "{content_type:?} does not read as a multipart media type")
            }
            MultipartError::NoParts => write!(f, "a multipart body states no parts"),
            MultipartError::BoundaryForm { boundary } => write!(
                f,
                "the stated boundary {boundary:?} is not 1 to 70 bchars ending in no space \
                 (RFC 2046 §5.1.1)"
            ),
            MultipartError::BoundaryInPart { boundary } => {
                write!(f, "the stated boundary {boundary:?} occurs inside a part")
            }
            MultipartError::Unwritable(refusal) => write!(f, "a part line: {refusal}"),
            MultipartError::Part(refusal) => write!(f, "a part does not read: {refusal}"),
            MultipartError::ReadBack(refusal) => {
                write!(f, "the framed body does not read back: {refusal}")
            }
            MultipartError::OtherParts => {
                write!(f, "the framed body reads back to other parts than those framed")
            }
            MultipartError::NotAPart => {
                write!(f, "the range named is no part's content in the body read")
            }
        }
    }
}

impl std::error::Error for MultipartError {}

/// Frame `drafts` under `container_type` (`multipart/mixed`,
/// `multipart/related`, …), each checked into a [`Part`] first.
///
/// A container type that already names a `boundary` uses it: refused when it
/// is off RFC 2046 §5.1.1's form or a part (a head line or its content)
/// contains it in any case. Otherwise the boundary is derived from the parts
/// ([`Boundary::derive`]), one no part holds.
pub fn compose(container_type: &str, drafts: &[MultipartPart]) -> Result<Composed, MultipartError> {
    let media = MediaType::parse(&SipStr::owned(container_type)).ok();
    if !media.as_ref().is_some_and(MediaType::is_multipart) {
        return Err(MultipartError::NotMultipart { content_type: container_type.to_string() });
    }
    if drafts.is_empty() {
        return Err(MultipartError::NoParts);
    }
    let parts = drafts.iter().map(Part::try_from).collect::<Result<Vec<_>, _>>()?;
    let stated = media.as_ref().is_some_and(|m| m.param("boundary").is_some());
    let content_type = if stated {
        container_type.to_string()
    } else {
        format!("{container_type};boundary={}", Boundary::derive(&parts).as_str())
    };
    let body = framed(&content_type, &parts)?;
    Ok(Composed { content_type, body })
}

/// The body framing `parts` under the boundary `content_type` names, once it
/// reads back under `content_type` to the same parts: the same head fields,
/// in order, and the same content.
pub(super) fn framed(content_type: &str, parts: &[Part]) -> Result<Vec<u8>, MultipartError> {
    let not_multipart = || MultipartError::NotMultipart { content_type: content_type.to_string() };
    let media = MediaType::parse(&SipStr::owned(content_type)).map_err(|_| not_multipart())?;
    let stated = media.param("boundary").and_then(ParamValue::as_str).unwrap_or_default();
    let boundary = Boundary::parse(stated)
        .map_err(|_| MultipartError::BoundaryForm { boundary: stated.to_string() })?;
    let blocks: Vec<Vec<u8>> = parts.iter().map(block_of).collect();
    if blocks.iter().any(|block| boundary.is_held_in(block)) {
        return Err(MultipartError::BoundaryInPart { boundary: stated.to_string() });
    }
    let body = Bytes::from(frame(&boundary, &blocks));
    read_back(&media, &body, parts)?;
    Ok(Vec::from(body))
}

/// Whether `body` reads under `media` to `parts`: the same head fields, in
/// order, and the same content; the refusal that says why not.
fn read_back(media: &MediaType, body: &Bytes, parts: &[Part]) -> Result<(), MultipartError> {
    let read = Multipart::read(media, body).map_err(MultipartError::ReadBack)?;
    if same_parts(read.parts(), parts) {
        Ok(())
    } else {
        Err(MultipartError::OtherParts)
    }
}

/// `draft` as a part: each of its lines written whole
/// ([`MultipartError::Unwritable`]), then its block read by the rules a part
/// of a read body meets, its container counted as one nesting level
/// ([`MultipartError::Part`]). A value reads with its SP and HTAB edges left
/// out.
impl TryFrom<&MultipartPart> for Part {
    type Error = MultipartError;

    fn try_from(draft: &MultipartPart) -> Result<Part, MultipartError> {
        if let Some(refusal) = part_refusal(draft) {
            return Err(MultipartError::Unwritable(refusal));
        }
        let stated = draft.headers.iter().map(|(name, value)| (name.as_str(), value.as_str()));
        let lines = std::iter::once(("Content-Type", draft.content_type.as_str())).chain(stated);
        let block = Bytes::from(write_block(lines, &draft.payload));
        let too_deep = MultipartError::Part(MultipartRefusal::TooDeep { max: MAX_DEPTH });
        let inner = Depth::new(MAX_DEPTH).descend().map_err(|_| too_deep)?;
        part_at(&block, 0..block.len(), "text/plain", &inner).map_err(MultipartError::Part)
    }
}

/// The block `part` frames as: its head lines, then its content.
fn block_of(part: &Part) -> Vec<u8> {
    write_block(pairs(part), part.content())
}

/// A part's block as it lies between two delimiter lines: each head line,
/// `name: value` and its CRLF, the empty line, then `content`.
fn write_block<'a>(lines: impl Iterator<Item = (&'a str, &'a str)>, content: &[u8]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in lines {
        block.extend_from_slice(name.as_bytes());
        block.extend_from_slice(b": ");
        block.extend_from_slice(value.as_bytes());
        block.extend_from_slice(b"\r\n");
    }
    block.extend_from_slice(b"\r\n");
    block.extend_from_slice(content);
    block
}

/// The body of `blocks` framed under `boundary` (RFC 2046 §5.1.1): a
/// delimiter line before each block, then the close delimiter. The CRLF
/// before a delimiter line belongs to it, never to the block it ends, so a
/// content ending in 0x0a rides byte-exact.
fn frame(boundary: &Boundary, blocks: &[Vec<u8>]) -> Vec<u8> {
    let dash = boundary.dash();
    let mut body = Vec::new();
    for block in blocks {
        body.extend_from_slice(&dash);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(block);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(&dash);
    body.extend_from_slice(b"--\r\n");
    body
}

/// Whether `read` are `framed`, part for part: the same head fields, name
/// and value in order, and the same content.
fn same_parts(read: &[Part], framed: &[Part]) -> bool {
    read.len() == framed.len()
        && read.iter().zip(framed).all(|(r, f)| pairs(r).eq(pairs(f)) && r.content() == f.content())
}

/// Each head field of `part`, name and value, in wire order.
fn pairs(part: &Part) -> impl Iterator<Item = (&str, &str)> {
    part.head().fields().iter().map(|field| (field.name(), field.value()))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
