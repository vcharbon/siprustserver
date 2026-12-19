//! The one multipart value (RFC 2045, RFC 2046 §5.1): a [`Multipart`] exists
//! only once its body has read under every rule, at every nesting level, so
//! whatever a reader takes from it every other reader takes too.
//!
//! [`Multipart::read`] reads a body by these rules, in this order, and
//! refuses it at the first one broken:
//!
//! - the media type is `multipart/…` and names a boundary of RFC 2046
//!   §5.1.1's form ([`Boundary::parse`]);
//! - its delimiter lines frame it ([`framing`]): a first
//!   delimiter opening a part, a close delimiter, no other line starting with
//!   the delimiter, and no delimiter after a bare LF or CR;
//! - each part's head reads ([`PartHead`]), and a stated `Content-Type` is a
//!   media type;
//! - a part the stack reads is coded as it is read ([`coding`]);
//! - a `multipart/…` part reads by the same rules, down to [`MAX_DEPTH`]
//!   levels, the outermost included; deeper is refused.
//!
//! A [`Part`] is made only by reading a block: a part of a body read, or a
//! draft's own block ([`compose`](fn@super::compose)).

use std::ops::Range;

use bounds::Depth;
use bytes::Bytes;

use super::entity::PartHead;
use super::{coding, framing, Boundary, MultipartRefusal, SingleField};
use crate::header::{HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;

/// How many multipart levels a body may nest, its own included.
pub(super) const MAX_DEPTH: usize = 4;

/// A multipart body read whole: its media type, which names its boundary,
/// its parts in order (at least one), and where its preamble and what
/// follows its close lie. Every range is one of the outermost body read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Multipart {
    media: MediaType,
    parts: Vec<Part>,
    preamble: Range<usize>,
    epilogue: Range<usize>,
}

/// One part of a [`Multipart`], or a draft checked into one: its head, its
/// media type, its content and, when it is itself multipart, what that
/// content reads as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    head: PartHead,
    media: MediaType,
    content: Bytes,
    offset: usize,
    /// Boxed, so a part that frames no body holds a pointer, not an empty
    /// [`Multipart`].
    nested: Option<Box<Multipart>>,
}

impl Multipart {
    /// `body` read as a multipart body of type `media`, or the refusal of
    /// the first rule it breaks (see the module doc). The parts share
    /// `body`'s bytes.
    pub fn read(media: &MediaType, body: &Bytes) -> Result<Multipart, MultipartRefusal> {
        read_at(media, body, 0..body.len(), &Depth::new(MAX_DEPTH))
    }

    pub fn media(&self) -> &MediaType {
        &self.media
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The parts, owned.
    pub fn into_parts(self) -> Vec<Part> {
        self.parts
    }

    /// What precedes the CRLF before the first delimiter line.
    pub fn preamble(&self) -> Range<usize> {
        self.preamble.clone()
    }

    /// What follows the close delimiter's `--`: its transport padding, its
    /// CRLF and the epilogue.
    pub fn epilogue(&self) -> Range<usize> {
        self.epilogue.clone()
    }
}

impl Part {
    pub fn head(&self) -> &PartHead {
        &self.head
    }

    /// The type the part states, or its container's default when it states
    /// none (RFC 2045 §5.2, RFC 2046 §5.1.5).
    pub fn media(&self) -> &MediaType {
        &self.media
    }

    /// The part's `Content-Type` value as written, or its container's
    /// default type when it states none.
    pub fn content_type(&self) -> &str {
        self.head.get(SingleField::ContentType).unwrap_or(self.media.token())
    }

    /// The content, byte for byte: what follows the head's empty line, up to
    /// the CRLF of the next delimiter line.
    pub fn content(&self) -> &Bytes {
        &self.content
    }

    /// Where [`content`](Self::content) lies in the outermost body read, or
    /// in a draft's own block.
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset.saturating_add(self.content.len())
    }

    /// What the content reads as, when the part is `multipart/…`.
    pub fn nested(&self) -> Option<&Multipart> {
        self.nested.as_deref()
    }
}

/// The type of a part of `container` that states none (RFC 2045 §5.2, RFC
/// 2046 §5.1.5).
fn default_part_type(container: &MediaType) -> &'static str {
    if container.subtype().eq_ignore_ascii_case("digest") {
        "message/rfc822"
    } else {
        "text/plain"
    }
}

/// [`Multipart::read`] of the `window` of `body`, `depth` levels down.
fn read_at(
    media: &MediaType,
    body: &Bytes,
    window: Range<usize>,
    depth: &Depth,
) -> Result<Multipart, MultipartRefusal> {
    if !media.is_multipart() {
        return Err(MultipartRefusal::NotMultipart { media: media.token().to_string() });
    }
    let inner = depth.descend().map_err(|_| MultipartRefusal::TooDeep { max: MAX_DEPTH })?;
    let stated = media.param("boundary").and_then(ParamValue::as_str);
    let boundary = Boundary::parse(stated.ok_or(MultipartRefusal::NoBoundary)?)?;
    let text = body.get(window.clone()).ok_or(MultipartRefusal::OutsideBody)?;
    let base = window.start;
    let framed = framing::framing(text, &boundary).map_err(|refused| match refused {
        MultipartRefusal::Delimiter { at, fault } => {
            MultipartRefusal::Delimiter { at: base.saturating_add(at), fault }
        }
        MultipartRefusal::DiscardText { at } => {
            MultipartRefusal::DiscardText { at: base.saturating_add(at) }
        }
        other => other,
    })?;
    let shift =
        |range: Range<usize>| base.saturating_add(range.start)..base.saturating_add(range.end);
    let default = default_part_type(media);
    let mut parts = Vec::with_capacity(framed.blocks.len());
    for block in framed.blocks {
        parts.push(part_at(body, shift(block), default, &inner)?);
    }
    Ok(Multipart {
        media: media.clone(),
        parts,
        preamble: shift(framed.preamble),
        epilogue: shift(framed.epilogue),
    })
}

/// The part whose block lies at `block` of `body`, typed `default` when it
/// states no type, its nested body read `depth` levels down.
pub(super) fn part_at(
    body: &Bytes,
    block: Range<usize>,
    default: &'static str,
    depth: &Depth,
) -> Result<Part, MultipartRefusal> {
    let (head, content_range) = PartHead::split(body, block)?;
    let media = match head.get(SingleField::ContentType) {
        Some(stated) => MediaType::parse(&SipStr::owned(stated)).map_err(|refused| {
            MultipartRefusal::HeadLine { reason: format!("Content-Type: {}", refused.reason) }
        })?,
        None => MediaType::new(default),
    };
    coding::part_coding(&media, &head)?;
    let content =
        crate::checked::slice(body, content_range.clone()).ok_or(MultipartRefusal::OutsideBody)?;
    let nested = if media.is_multipart() {
        Some(Box::new(read_at(&media, body, content_range.clone(), depth)?))
    } else {
        None
    };
    Ok(Part { head, media, content, offset: content_range.start, nested })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
