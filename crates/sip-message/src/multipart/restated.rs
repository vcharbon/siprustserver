//! Where a body holds its session description and how the body frames it,
//! and the body with that description restated: the writer a relay that
//! rewrites a description (its origin, its version, its order) goes through,
//! read back like every other multipart writer's body.

use std::ops::Range;

use bounds::Depth;
use bytes::Bytes;

use super::value::MAX_DEPTH;
use super::{Multipart, MultipartError, Part, SingleField};
use crate::header::MediaType;

/// The session description of a body: the range holding it and, when the
/// body is `multipart/…`, the type the body reads under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptionAt {
    range: Range<usize>,
    framing: Option<MediaType>,
}

impl DescriptionAt {
    /// The whole of a bare body of `len` bytes.
    pub fn whole(len: usize) -> DescriptionAt {
        DescriptionAt { range: 0..len, framing: None }
    }

    /// The part of a body read under `framing` whose content lies at `range`.
    pub(super) fn framed(range: Range<usize>, framing: MediaType) -> DescriptionAt {
        DescriptionAt { range, framing: Some(framing) }
    }

    /// Where the description lies in the body.
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    /// Whether the description is a part of a `multipart/…` body, which
    /// [`restated`](Self::restated) may refuse.
    pub fn is_framed(&self) -> bool {
        self.framing.is_some()
    }

    /// `body` with `sdp` in place of its description. A bare description is
    /// `sdp` itself. A framed one is its part's content replaced, the
    /// `Content-Length` its part and every part enclosing it state restated
    /// (each counting the lengths restated inside it),
    /// and the body read back under its type to the same parts, nested ones
    /// included, holding the same content but `sdp` in the description's
    /// place; a body that does not is refused, never returned.
    pub fn restated(&self, body: &[u8], sdp: &[u8]) -> Result<Vec<u8>, MultipartError> {
        let Some(media) = &self.framing else { return Ok(sdp.to_vec()) };
        let read = Multipart::read(media, &Bytes::copy_from_slice(body))
            .map_err(|_| MultipartError::NotAPart)?;
        let path = path_to(&read, &self.range, &Depth::new(MAX_DEPTH));
        let path = path.ok_or(MultipartError::NotAPart)?;
        let mut edits = vec![(self.range.clone(), sdp.to_vec())];
        let (mut removed, mut added) = (self.range.len(), sdp.len());
        for part in path {
            let Some(field) =
                part.head().fields().iter().find(|f| SingleField::ContentLength.is(f.name()))
            else {
                continue;
            };
            let length = (part.content().len().checked_sub(removed))
                .and_then(|kept| kept.checked_add(added))
                .ok_or(MultipartError::NotAPart)?;
            let stated = length.to_string().into_bytes();
            removed = removed.checked_add(field.span().len()).ok_or(MultipartError::NotAPart)?;
            added = added.checked_add(stated.len()).ok_or(MultipartError::NotAPart)?;
            edits.push((field.span(), stated));
        }
        edits.sort_by_key(|(range, _)| range.start);
        let out = Bytes::from(spliced(body, &edits).ok_or(MultipartError::NotAPart)?);
        let back = Multipart::read(media, &out).map_err(MultipartError::ReadBack)?;
        let (was, now) = (shape(&read), shape(&back));
        let same_part = |(level, held): &(usize, Held), (back_level, holds): &(usize, Held)| {
            level == back_level
                && match (held, holds) {
                    (Held::Body, Held::Body) => true,
                    (Held::Content(was), Held::Content(now)) if *was == self.range => {
                        out.get(now.clone()) == Some(sdp)
                    }
                    (Held::Content(was), Held::Content(now)) => {
                        body.get(was.clone()) == out.get(now.clone())
                    }
                    _ => false,
                }
        };
        if was.len() != now.len() || !was.iter().zip(&now).all(|(a, b)| same_part(a, b)) {
            return Err(MultipartError::OtherParts);
        }
        Ok(Vec::from(out))
    }
}

/// What a part holds: a body framed under its own type, or content.
enum Held {
    Body,
    Content(Range<usize>),
}

/// The parts of `multipart` holding `range`, innermost first, the first one
/// the part whose content is `range`; `None` where no part's content is, at
/// most `depth` levels down.
fn path_to<'a>(
    multipart: &'a Multipart,
    range: &Range<usize>,
    depth: &Depth,
) -> Option<Vec<&'a Part>> {
    let inner = depth.descend().ok()?;
    multipart.parts().iter().find_map(|part| {
        let held = part.range();
        if held == *range && part.nested().is_none() {
            return Some(vec![part]);
        }
        let within = held.start <= range.start && range.end <= held.end;
        let mut path = path_to(part.nested().filter(|_| within)?, range, &inner)?;
        path.push(part);
        Some(path)
    })
}

/// Each part of `multipart`, nested ones included, in order: its nesting
/// level and what it holds, down to the depth a body reads to.
fn shape(multipart: &Multipart) -> Vec<(usize, Held)> {
    let mut out = Vec::new();
    walk(multipart, 0, &Depth::new(MAX_DEPTH), &mut out);
    out
}

fn walk(multipart: &Multipart, level: usize, depth: &Depth, out: &mut Vec<(usize, Held)>) {
    let Ok(inner) = depth.descend() else { return };
    for part in multipart.parts() {
        match part.nested() {
            Some(nested) => {
                out.push((level, Held::Body));
                walk(nested, level.saturating_add(1), &inner, out);
            }
            None => out.push((level, Held::Content(part.range()))),
        }
    }
}

/// `body` with each of `edits`, in order and apart, put in place of its
/// range; `None` where a range lies outside `body` or overlaps the one before.
fn spliced(body: &[u8], edits: &[(Range<usize>, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut at = 0;
    for (range, text) in edits {
        out.extend_from_slice(body.get(at..range.start)?);
        out.extend_from_slice(text);
        at = range.end;
    }
    out.extend_from_slice(body.get(at..)?);
    Some(out)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
