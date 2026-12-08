//! The codings a body the stack reads may state: the stack decodes none, so a
//! body or part it reads as its type (`application/sdp`, `multipart/…`) is
//! coded in an identity encoding, or a peer that decodes it would read
//! another body than the one the stack reads.
//!
//! - `Content-Encoding` (RFC 3261 §20.12) states `identity` or nothing;
//! - a `multipart/…` body's or part's `Content-Transfer-Encoding` is `7bit`,
//!   `8bit` or `binary` (RFC 2045 §6.4);
//! - an `application/sdp` body's or part's `Content-Transfer-Encoding`, when
//!   stated, is `7bit`, `8bit` or `binary` (RFC 2045 §6.2), as RFC 5621 §3.2
//!   asks of SIP.
//!
//! A message body states its codings in the message head, a part in its own.

use super::entity::{PartHead, SingleField};
use super::MultipartRefusal;
use crate::header::{HeaderId, MediaType};
use crate::header_table::HeaderTable;
use crate::whitespace;

/// The `Content-Transfer-Encoding` values that leave the content as it is
/// (RFC 2045 §6.2).
const IDENTITY_TRANSFER: [&str; 3] = ["7bit", "8bit", "binary"];

/// Whether the stack reads a body or part of type `media` as that type.
pub(crate) fn is_read(media: &MediaType) -> bool {
    media.is_sdp() || media.is_multipart()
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
    let codings = headers.of_id(HeaderId::ContentEncoding).map(|line| line.value.as_str());
    let transfer = headers.of_id(HeaderId::ContentTransferEncoding).next();
    body_coding(media, codings, transfer.map(|line| line.value.as_str()))
}

/// The refusal of a coding the part of type `media` whose head is `head`
/// states and the stack would have to decode to read it.
pub(super) fn part_coding(media: &MediaType, head: &PartHead) -> Result<(), MultipartRefusal> {
    body_coding(
        media,
        head.values("Content-Encoding"),
        head.get(SingleField::ContentTransferEncoding),
    )
}

/// The refusal of a coding a body or part of type `media` states and the
/// stack would have to decode to read it: a `Content-Encoding` of
/// `content_codings` other than `identity`, or a `transfer` encoding other
/// than an identity one. A type the stack does not read states any.
pub(crate) fn body_coding<'a>(
    media: &MediaType,
    content_codings: impl IntoIterator<Item = &'a str>,
    transfer: Option<&str>,
) -> Result<(), MultipartRefusal> {
    if !is_read(media) {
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
