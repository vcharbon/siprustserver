//! Where a body holds its session description (RFC 3261 §13.2.1, RFC 5621):
//! the one reading every offer/answer decision rests on.
//!
//! - A description is a non-empty body or part typed `application/sdp` whose
//!   disposition is absent or `session`, SDP's default (RFC 3261 §20.11, RFC
//!   5621 §8.2); an `early-session` or `render` one is no offer or answer.
//! - A [`Multipart`] is searched part by part, nested ones included: the first
//!   description of a `mixed` (or any other) body, the last of an
//!   `alternative` one (RFC 2046 §5.1.4, RFC 5621 §6.1). The disposition of a
//!   multipart body or part never hides what it frames.

use bounds::Depth;

use crate::header::{ContentDisposition, HeaderValue, MediaType};
use crate::sip_str::SipStr;

use super::entity::SingleField;
use super::value::MAX_DEPTH;
use super::{Multipart, Part};

/// Whether a body of disposition `disposition` (a `Content-Disposition`
/// value, `None` when none is stated) is a session's: absent, or one that
/// reads as `session`.
fn is_session(disposition: Option<&str>) -> bool {
    disposition.is_none_or(|text| {
        ContentDisposition::parse(&SipStr::owned(text)).is_ok_and(|d| d.is("session"))
    })
}

/// Whether a body or part typed `media` and disposed `disposition` may be a
/// session description: `application/sdp`, its disposition a session's
/// whatever its `handling`.
pub(super) fn is_candidate(media: &MediaType, disposition: Option<&str>) -> bool {
    media.is_sdp() && is_session(disposition)
}

/// Whether a body typed `media`, disposed `disposition` and holding `content`
/// is a session description itself: a non-empty candidate.
pub(super) fn is_description(media: &MediaType, disposition: Option<&str>, content: &[u8]) -> bool {
    is_candidate(media, disposition) && !content.is_empty()
}

impl Multipart {
    /// The part holding this body's session description, nested or not, and
    /// which of [`parts`](Multipart::parts) frames it; `None` where the body
    /// holds none.
    pub fn description(&self) -> Option<(usize, &Part)> {
        search(self, &Depth::new(MAX_DEPTH))
    }
}

/// [`Multipart::description`] of `multipart`, `depth` levels down.
fn search<'a>(multipart: &'a Multipart, depth: &Depth) -> Option<(usize, &'a Part)> {
    let inner = depth.descend().ok()?;
    let mut found = multipart.parts().iter().enumerate().filter_map(|(index, part)| {
        if let Some(nested) = part.nested() {
            return search(nested, &inner).map(|(_, held)| (index, held));
        }
        let disposition = part.head().get(SingleField::ContentDisposition);
        is_description(part.media(), disposition, part.content()).then_some((index, part))
    });
    if multipart.media().subtype().eq_ignore_ascii_case("alternative") {
        found.next_back()
    } else {
        found.next()
    }
}
