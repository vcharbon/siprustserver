//! Whether a part's lines can be framed whole: its `Content-Type` value and
//! each of its header lines, a part field [`mime_names`] passes (RFC 2045
//! §3, ADR-0053).

use super::mime_names::{self, SingleField};
use super::MultipartPart;
use crate::write_check::WriteRefusal;

/// The first line of `part` that cannot be written whole: its `Content-Type`
/// value, or one of its header lines.
pub(super) fn part_refusal(part: &MultipartPart) -> Option<WriteRefusal> {
    content_type_refusal(part)
        .and_then(|()| {
            part.headers.iter().try_for_each(|(name, value)| mime_names::field_refusal(name, value))
        })
        .err()
}

/// `part` with every header line that cannot be written whole left out, or
/// `None` when its `Content-Type` cannot be; each refusal lands in `refused`.
pub(super) fn writable(
    mut part: MultipartPart,
    refused: &mut Vec<WriteRefusal>,
) -> Option<MultipartPart> {
    if let Err(refusal) = content_type_refusal(&part) {
        refused.push(refusal);
        return None;
    }
    part.headers.retain(|(name, value)| match mime_names::field_refusal(name, value) {
        Ok(()) => true,
        Err(refusal) => {
            refused.push(refusal);
            false
        }
    });
    Some(part)
}

fn content_type_refusal(part: &MultipartPart) -> Result<(), WriteRefusal> {
    mime_names::field_refusal(SingleField::ContentType.name(), &part.content_type)
}
