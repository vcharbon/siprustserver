//! The parts of a body framed under a boundary a caller names, located rather
//! than copied, and the ranges no part covers: views of the body read as
//! `multipart/mixed` ([`Multipart::read`]).

use std::ops::Range;

use bytes::Bytes;

use super::{Multipart, MultipartRefusal, Part, SingleField};
use crate::header::{MediaType, ParamValue};
use crate::sip_str::SipStr;

/// One part LOCATED in a framed body: its head as read, its content
/// addressed as `offset`/`len` into the body itself. Every head view is
/// built from the one head on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedPart {
    part: Part,
    /// Where the part's content starts in the body [`decompose`] walked.
    pub offset: usize,
    /// The content's length in bytes.
    pub len: usize,
}

impl LocatedPart {
    /// The part's `Content-Type`, parameters included — `text/plain` where
    /// the block states none (RFC 2045 §5.2).
    pub fn content_type(&self) -> &str {
        self.part.content_type()
    }

    /// The part's `Content-ID`, where it states one.
    pub fn content_id(&self) -> Option<&str> {
        self.part.head().get(SingleField::ContentId)
    }

    /// Every further entity header, `(name, value)`, in wire order and with
    /// the part's own spelling, `Content-Type` and `Content-ID` aside — what
    /// a byte-exact replay has to put back (RFC 2045 §3).
    pub fn headers(&self) -> Vec<(String, String)> {
        self.pairs_but(&[SingleField::ContentType, SingleField::ContentId])
    }

    /// Every entity header but `Content-Type`, `Content-ID` included, in wire
    /// order and with the part's own spelling.
    pub fn entity_headers(&self) -> Vec<(String, String)> {
        self.pairs_but(&[SingleField::ContentType])
    }

    /// Every entity header, `Content-Type` included, as its name and the
    /// range of its value in the body [`decompose`] walked, folds included,
    /// in wire order.
    pub fn entity_spans(&self) -> Vec<(String, Range<usize>)> {
        self.part.head().fields().iter().map(|f| (f.name().to_string(), f.span())).collect()
    }

    fn pairs_but(&self, own: &[SingleField]) -> Vec<(String, String)> {
        let kept = self.part.head().fields_but(own);
        kept.map(|f| (f.name().to_string(), f.value().to_string())).collect()
    }
}

impl From<Part> for LocatedPart {
    fn from(part: Part) -> Self {
        let (offset, len) = (part.range().start, part.content().len());
        LocatedPart { part, offset, len }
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
    read_under(body, boundary).map_or_else(
        |_| Vec::new(),
        |read| read.into_parts().into_iter().map(LocatedPart::from).collect(),
    )
}

/// The ranges of `body` that no delimiter line and no part [`decompose`]
/// locates under `boundary` cover, in order: the preamble and what follows
/// the close delimiter's `--` (the epilogue), and the whole body when it does
/// not read (RFC 2046 §5.1.1).
pub fn outside_parts(body: &[u8], boundary: &str) -> Vec<Range<usize>> {
    match read_under(body, boundary) {
        Ok(read) => {
            [read.preamble(), read.epilogue()].into_iter().filter(|r| !r.is_empty()).collect()
        }
        Err(_) if body.is_empty() => Vec::new(),
        Err(_) => std::iter::once(0..body.len()).collect(),
    }
}
