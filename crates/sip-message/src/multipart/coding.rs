//! The codings a body the stack reads may state: the stack decodes none, so a
//! body or part it reads as its type is coded in an identity encoding, or a
//! peer that decodes it would read another body than the one the stack reads.
//! The stack reads a `multipart/…` container at any level and a session
//! description candidate ([`is_candidate`]); any other body or part is
//! opaque content, any coding it states is accepted, and it is never a
//! description (RFC 3261 §8.2.3 refuses only what the UAS must read).
//!
//! - `Content-Encoding` (RFC 3261 §20.12) states `identity` or nothing;
//! - a `multipart/…` body's or part's `Content-Transfer-Encoding` is `7bit`,
//!   `8bit` or `binary` (RFC 2045 §6.4);
//! - a candidate's `Content-Transfer-Encoding`, when stated, is `7bit`,
//!   `8bit` or `binary` (RFC 2045 §6.2), as RFC 5621 §3.2 asks of SIP.
//!
//! A message body states its codings and disposition in the message head, a
//! part in its own. A coded candidate marked `handling=optional` is refused,
//! not ignored as RFC 3261 §8.2.3 allows.

use super::description::is_candidate;
use super::entity::PartHead;
use super::MultipartRefusal;
use super::SingleField;
use crate::header::{HeaderId, MediaType};
use crate::header_table::HeaderTable;
use crate::whitespace;

/// The `Content-Transfer-Encoding` values that leave the content as it is
/// (RFC 2045 §6.2).
const IDENTITY_TRANSFER: [&str; 3] = ["7bit", "8bit", "binary"];

/// Whether the stack reads a body or part of type `media` disposed
/// `disposition` (its `Content-Disposition` value, `None` when none is
/// stated) as that type: a multipart container whatever its disposition, or
/// a session description candidate.
fn is_read(media: &MediaType, disposition: Option<&str>) -> bool {
    media.is_multipart() || is_candidate(media, disposition)
}

/// The refusal of the first coding other than `identity` the
/// `Content-Encoding` values `values` state, each a comma-separated list.
fn identity_only<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<(), MultipartRefusal> {
    let codings = values.into_iter().flat_map(|value| value.split(','));
    match codings
        .map(whitespace::trim)
        .find(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity"))
    {
        Some(coding) => Err(MultipartRefusal::ContentEncoding { coding: coding.to_string() }),
        None => Ok(()),
    }
}

/// The refusal of a coding the body of type `media` of the message whose head
/// is `headers` states ([`body_coding`]).
pub(crate) fn message_coding(
    headers: &HeaderTable,
    media: &MediaType,
) -> Result<(), MultipartRefusal> {
    let first = |id| headers.of_id(id).next().map(|line| line.value.as_str());
    let codings = headers.of_id(HeaderId::ContentEncoding).map(|line| line.value.as_str());
    let disposition = first(HeaderId::ContentDisposition);
    body_coding(media, disposition, codings, first(HeaderId::ContentTransferEncoding))
}

/// The refusal of a coding the part of type `media` whose head is `head`
/// states and the stack would have to decode to read it.
pub(super) fn part_coding(media: &MediaType, head: &PartHead) -> Result<(), MultipartRefusal> {
    body_coding(
        media,
        head.get(SingleField::ContentDisposition),
        head.values("Content-Encoding"),
        head.get(SingleField::ContentTransferEncoding),
    )
}

/// The refusal of a coding a body or part of type `media` disposed
/// `disposition` states and the stack would have to decode to read it
/// ([`is_read`]): a `Content-Encoding` of `content_codings` other than
/// `identity`, or a `transfer` encoding other than an identity one. A body or
/// part the stack does not read states any.
pub(crate) fn body_coding<'a>(
    media: &MediaType,
    disposition: Option<&str>,
    content_codings: impl IntoIterator<Item = &'a str>,
    transfer: Option<&str>,
) -> Result<(), MultipartRefusal> {
    if !is_read(media, disposition) {
        return Ok(());
    }
    identity_only(content_codings)?;
    let Some(stated) = transfer.map(whitespace::trim) else { return Ok(()) };
    if IDENTITY_TRANSFER.iter().any(|identity| stated.eq_ignore_ascii_case(identity)) {
        return Ok(());
    }
    let encoding = stated.to_string();
    Err(if media.is_multipart() {
        MultipartRefusal::MultipartTransferEncoding { encoding }
    } else {
        MultipartRefusal::SdpTransferEncoding { encoding }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_the_one_coding_read() {
        assert_eq!(identity_only([]), Ok(()));
        assert_eq!(identity_only(["identity", " IDENTITY ,identity"]), Ok(()));
        for coded in [vec!["gzip"], vec!["identity, gzip"], vec!["identity", "deflate"]] {
            assert!(
                matches!(
                    identity_only(coded.clone()),
                    Err(MultipartRefusal::ContentEncoding { .. })
                ),
                "{coded:?}"
            );
        }
        assert_eq!(
            identity_only(["identity , x-coded"]),
            Err(MultipartRefusal::ContentEncoding { coding: "x-coded".into() })
        );
    }
}
