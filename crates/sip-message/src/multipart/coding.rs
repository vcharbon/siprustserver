//! The codings a body the stack reads may state: the stack decodes none, so a
//! body or part it reads as its type (`application/sdp`, `multipart/…`) is
//! coded in an identity encoding, or a peer that decodes it would read
//! another body than the one the stack reads.
//!
//! - `Content-Encoding` (RFC 3261 §20.12) states `identity` or nothing;
//! - a `multipart/…` part's `Content-Transfer-Encoding` is `7bit`, `8bit` or
//!   `binary` (RFC 2045 §6.4);
//! - an `application/sdp` part's `Content-Transfer-Encoding`, when stated, is
//!   `7bit`, `8bit` or `binary` (RFC 2045 §6.2), as RFC 5621 §3.2 asks of SIP.

use super::entity::{PartHead, SingleField};
use super::MultipartRefusal;
use crate::header::MediaType;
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
pub(crate) fn identity_only<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), MultipartRefusal> {
    let codings = values.into_iter().flat_map(|value| value.split(','));
    match codings
        .map(whitespace::trim)
        .find(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity"))
    {
        Some(coding) => Err(MultipartRefusal::ContentEncoding { coding: coding.to_string() }),
        None => Ok(()),
    }
}

/// The refusal of a coding the part of type `media` whose head is `head`
/// states and the stack would have to decode to read it.
pub(super) fn part_coding(media: &MediaType, head: &PartHead) -> Result<(), MultipartRefusal> {
    if !is_read(media) {
        return Ok(());
    }
    identity_only(head.values("Content-Encoding"))?;
    let Some(stated) = head.get(SingleField::ContentTransferEncoding) else { return Ok(()) };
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
